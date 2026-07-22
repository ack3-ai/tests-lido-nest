"""Fuzz suite — NEST automated-buybacks.

Fuzz unit: BuybackAllocator + BuybackExecutor. ONE FuzzTest class, ONE pre_sequence.

Integration:
  - REAL Curve Twocrypto-NG pool (Vyper 0.4.1 bytecode via RawDeployer) — coin0=LDO, coin1=wstETH.
  - REAL in-repo Stonks/Order/AmountConverter + CoW stubs; CoW fill via `relayer.fill(order)` which
    runs the genuine `Order.isValidSignature` ERC1271 path and pulls stETH from the order to AGENT.
  - MOCK Chainlink feeds behind the real OracleRouter; MOCK stETH (shares+rebase) / wstETH / revenue.

No shared helper functions — every flow/invariant inlines its own
Solidity math and shadow logic (duplication is intentional).

Run:  wake test tests/test_fuzz1.py
Prereq: tests/Twocrypto.bin and tests/TwocryptoMath.bin present (committed).
"""

import logging
import os
from dataclasses import dataclass


from wake.testing import chain, Account, Address, Abi, Error, must_revert, may_revert, mint_erc20
from wake.testing.fuzzing import FuzzTest, flow, invariant, random_int, random_bool
from wake.core import get_logger

from pytypes.stonks.contracts.stubs.CoWSwapVaultRelayerStub import IOrder
from pytypes.tests.RawDeployer import RawDeployer
from pytypes.tests.MockERC20 import MockERC20
from pytypes.tests.migrated_contracts.StETHMigrated import MigratedStETH
from pytypes.core.contracts._0_6_12.WstETH import WstETH
from pytypes.core.contracts._0_6_12.interfaces.IStETH import IStETH
from pytypes.stonks.contracts.automatedbuybacks.revenue.StakingRevenueSource import StakingRevenueSource
from pytypes.stonks.contracts.test.StakingRevenueSourceStubs import LidoLocatorStub, StakingRouterStub
from pytypes.tests.ICurveTwocryptoExtra import ICurveTwocryptoExtra
from pytypes.stonks.contracts.interfaces.ICurvePool import ICurvePool
from pytypes.stonks.contracts.stubs.ChainlinkFeedRegistryStub import ChainlinkFeedRegistryStub
from pytypes.stonks.contracts.stubs.CoWSwapSettlementStub import CoWSwapSettlementStub
from pytypes.stonks.contracts.stubs.CoWSwapVaultRelayerStub import CoWSwapVaultRelayerStub
from pytypes.stonks.contracts.routers.OracleRouter import OracleRouter
from pytypes.stonks.contracts.interfaces.IOracleRouter import IOracleRouter
from pytypes.stonks.contracts.AmountConverter import AmountConverter
from pytypes.stonks.contracts.Order import Order
from pytypes.stonks.contracts.Stonks import Stonks
from pytypes.stonks.contracts.automatedbuybacks.BuybackExecutor import BuybackExecutor
from pytypes.stonks.contracts.automatedbuybacks.BuybackAllocator import BuybackAllocator
from pytypes.stonks.node_modules.openzeppelin.contracts.token.ERC20.IERC20 import IERC20

logger = get_logger(__name__)
logger.setLevel(logging.INFO)

ONE = 10**18
MAX_BASIS_POINTS = 10_000
USD = Address("0x0000000000000000000000000000000000000348")
DAY = 86400
YEAR = 365 * DAY
# Curve Vyper creation-bytecode artifacts (Twocrypto.bin, TwocryptoMath.bin) live alongside this file.
ART = os.path.dirname(__file__)

# allocator config (USD 1e18-scaled)
DAILY_CAP = 100_000 * ONE
YEARLY_CAP = 10_000_000 * ONE
RESERVE_RATE = 1_000 * ONE
MIN_STETH_PRICE = 100 * ONE
MIN_SPEND = 10 * ONE
SURPLUS_BP = 5000
# executor config
DIV_TOL_BPS = 500
MIN_ORDER = ONE // 10            # 0.1 stETH
MAX_ORDER = 1_000 * ONE
MIN_DEPOSIT_USD = ONE            # $1
MAX_DEPOSIT_USD = 1_000_000 * ONE
BOOTSTRAP_TVL = 100_000 * ONE
ORDER_DURATION = 1800

# Tolerance (wei) for stETH balance-delta assertions. REAL stETH (migrated) settles transfers in
# SHARES, so each hop debits getPooledEthByShares(getSharesByPooledEth(amount)) — a round-trip loss
# of ~1-2 wei — and the allocator->executor->stonks paths chain several hops plus the dust holder.
# Real stETH needs a wider band; 16 wei is ~4x the observed
# worst case and still ~1e17x smaller than any real deposit/forward bug. Centralized here so the
# rounding budget is documented in one place.
STETH_DUST = 16


def _bin(name: str) -> bytes:
    with open(os.path.join(ART, name)) as f:
        return bytes.fromhex(f.read().strip().removeprefix("0x"))


def _pack2(p1: int, p2: int) -> int:
    return p1 | (p2 << 128)


def _pack3(x) -> int:
    return (x[0] << 128) | (x[1] << 64) | x[2]


@dataclass
class StEthShadow:
    """DATA-only mirror of MigratedStETH's global share accounting (StETHMigrated.sol). A stETH
    balance is DERIVED -- shares * total_pooled // total_shares -- so a flow computes it INLINE from
    these fields (no model methods); the share math is therefore visible right in the flow that uses
    it. `total_shares`/`total_pooled` move only on mint/rebase (transfers don't), so the suite feeds
    every mint/rebase here to keep the totals exact. Round-down `//` matches Solidity SafeMath.div."""
    total_shares: int
    total_pooled: int
    shares: dict  # Address -> shares


@dataclass
class PendingOrder:
    """Advisory snapshot of the order placed by flow_place_order, handed to flow_cow_settle which
    reconciles it against the live executor tracking before settling. Replaces a string-keyed dict so
    the fields are typed and visible."""
    address: Address
    valid_to: int
    placed_ts: int
    price_steth: int
    price_ldo: int
    ratio: int
    sell_amount: int
    min_buy: int
    receiver: Address  # bought-LDO destination: treasury (treasury mode) or executor (LP mode)


class BuybacksV2Test(FuzzTest):
    # Every instance attribute is declared here with a type AND a class-body default, so pyright's
    # reportUnannotatedClassAttribute + reportUninitializedInstanceVariable are both satisfied. The
    # real values are assigned in pre_sequence (run at the start of every sequence).
    # ---- accounts (no roles unless granted in pre_sequence) ----
    deployer: Account
    admin: Account
    treasury: Account
    keeper: Account
    stranger: Account
    exec_no_da: Account
    exec_no_mgr: Account
    exec_no_emg: Account
    alloc_no_da: Account
    alloc_no_mgr: Account
    donor: Account                      # untracked EOA: donates tokens INTO protocol contracts
    actor: Account                      # untracked external attacker: perturbs the Curve pool
    # ---- token / oracle / CoW / Curve contracts ----
    steth: MigratedStETH
    wsteth: WstETH
    ldo: MockERC20
    oracle: OracleRouter
    feed_registry: ChainlinkFeedRegistryStub
    amount_converter: AmountConverter
    order_sample: Order
    settlement: CoWSwapSettlementStub
    relayer: CoWSwapVaultRelayerStub
    pool: ICurvePool
    poolx: ICurveTwocryptoExtra
    executor: BuybackExecutor
    allocator: BuybackAllocator
    stonks_treasury: Stonks
    stonks_lp: Stonks
    sources: list[StakingRevenueSource]
    rev_cum: dict[Address, int]
    # ---- prices (1e18-scaled USD) ----
    price_ldo: int
    price_steth: int
    # ---- shadow state (ints mirror chain values / timestamps; bools mirror modes) ----
    budget_usd: int
    last_total_revenue: int
    reserve_anchor_ts: int
    activation_ts: int
    baseline_total_shares: int
    max_daily_end: int
    max_yearly_end: int
    lp_mode: bool
    paused: bool
    _crossed_multiday: bool
    # ---- order-lifecycle handoff + sticky leaked-state shadows ----
    pending_order: PendingOrder | None  # advisory snapshot of the last placed order (reconcile vs chain)
    stonks_sig_paused: dict[Address, bool]  # per-Stonks global signatures-pause (settle predicts the revert)
    feed_enabled: dict[Address, bool]   # per-token oracle feed on/off (sticky outage)
    # ---- model-based allocator shadow (flows predict from these, never read) ----
    st: StEthShadow                     # global stETH share shadow (exact totals; allocator shares tracked)
    surplus_share_bp: int               # mirrors allocator.surplusShareBP()
    reserve_rate: int                   # mirrors allocator.reserveDailyRateUSD()
    daily_cap: int                      # mirrors allocator.dailyCapUSD()
    yearly_cap: int                     # mirrors allocator.yearlyCapUSD()
    min_steth_price: int                # mirrors allocator.minStEthPriceUSD()
    min_spend: int                      # mirrors allocator.minSpendPerCallUSD()
    daily_spent: int                    # mirrors allocator.daily().spentUSD (stored, time-reset on roll)
    daily_end: int                      # mirrors allocator.daily().endTS
    yearly_spent: int                   # mirrors allocator.yearly().spentUSD
    yearly_end: int                     # mirrors allocator.yearly().endTS
    pending_steth: dict[Address, int]   # per-source pending stETH wei (push grows it, convert realizes it)
    price_unit: int
    report_ts: int
    staking_router: StakingRouterStub
    locator: LidoLocatorStub
    # ---- model-based executor/order shadow (flows predict from these, never read) ----
    exec_min_order: int                 # mirrors executor.minAllowedOrderAmount()
    exec_max_order: int                 # mirrors executor.maxAllowedOrderAmount()
    exec_min_deposit: int               # mirrors executor.minDepositValueUsd()
    exec_max_deposit: int               # mirrors executor.maxDepositValueUsd()
    exec_div_tol: int                   # mirrors executor.poolPriceDivergenceToleranceBps()
    exec_bootstrap_tvl: int             # mirrors executor.poolBootstrapMinTvlUsd()
    creation_paused: dict[Address, bool]  # per-Stonks creation pause (executor.getPlacementStatus / Stonks.isCreationPaused)
    da_role: bytes                      # cached role constants (constant after deploy; cached so flows don't read)
    mgr_role: bytes
    emg_role: bytes
    ldo_bal: dict[Address, int]         # plain LDO balances per tracked account
    wsteth_bal: dict[Address, int]      # plain wstETH balances per tracked account
    lp_balance: int                     # executor's Curve LP-token balance (from LiquidityAdded/Removed events)
    last_order: Address                 # mirrors executor.lastOrderAddress() (Address(0) = none)
    last_order_valid_to: int            # mirrors executor.lastOrderValidTo()
    ext_lp: int                         # the deployer's seed Curve LP balance (for external removes)

    def pre_sequence(self) -> None:
        self.deployer = chain.accounts[0]
        self.treasury = chain.accounts[1]
        self.keeper = chain.accounts[2]
        self.stranger = chain.accounts[3]  # holds NO roles — used for unauthorized-caller assertions
        self.admin = self.deployer
        self.donor = chain.accounts[9]     # untracked: donates tokens into protocol contracts
        self.actor = chain.accounts[10]    # untracked: external attacker perturbing the Curve pool

        # ---- tokens ----
        self.steth = MigratedStETH.deploy(from_=self.deployer)  # REAL Lido stETH share math (0.4.24 -> 0.6.2 migrated)
        self.wsteth = WstETH.deploy(IStETH(self.steth.address), from_=self.deployer)  # REAL Lido wstETH (0.6.12)
        self.ldo = MockERC20.deploy("Lido DAO", "LDO", from_=self.deployer)

        # ---- oracle (real) + mock chainlink feeds ----
        self.price_ldo = 1 * ONE
        self.price_steth = 3000 * ONE
        self.feed_registry = ChainlinkFeedRegistryStub.deploy(self.deployer, self.deployer, from_=self.deployer)
        self.oracle = OracleRouter.deploy(self.admin, self.feed_registry, from_=self.deployer)
        for tok, px in ((self.steth.address, self.price_steth), (self.ldo.address, self.price_ldo)):
            self.feed_registry.setFeed(
                tok, USD,
                ChainlinkFeedRegistryStub.FeedStub(
                    aggregator=self.feed_registry.address, roundId=1, answeredInRound=1,
                    decimals=8, startedAt=0, updatedAt=chain.blocks["latest"].timestamp, answer=px // 10**10),
                from_=self.deployer)
            self.oracle.setTokenFeed(tok, IOracleRouter.QuoteDenomination.USD, 4_000_000_000, True, from_=self.admin)

        # ---- REAL Curve pool (coin0=LDO, coin1=wstETH), seeded ----
        raw = RawDeployer.deploy(from_=self.deployer)
        math_addr = raw.deployCode(_bin("TwocryptoMath.bin"), from_=self.deployer).return_value
        A, gamma = 400_000, 145_000_000_000_000
        mid_fee, out_fee, fee_gamma = 26_000_000, 45_000_000, 230_000_000_000_000
        aep, adj, ma = 2_000_000_000_000, 146_000_000_000_000, 866
        initial_price = self.price_steth  # LDO per wstETH ~= LDO per stETH at stEthPerToken~=1
        ctor = Abi.encode(
            ["string", "string", "address[2]", "address", "bytes32",
             "uint256", "uint256", "uint256", "uint256", "uint256"],
            ["NEST LDO/wstETH", "NESTLP", [self.ldo.address, self.wsteth.address], math_addr, bytes(32),
             _pack2(1, 1), _pack2(gamma, A), _pack3([mid_fee, out_fee, fee_gamma]),
             _pack3([aep, adj, ma]), initial_price],
        )
        pool_addr = raw.deployCode(_bin("Twocrypto.bin") + ctor, from_=self.deployer).return_value
        self.pool = ICurvePool(pool_addr)
        self.poolx = ICurveTwocryptoExtra(pool_addr)
        assert self.pool.coins(0) == self.ldo.address and self.pool.coins(1) == self.wsteth.address

        seed_wst = 200 * ONE
        seed_ldo = seed_wst * initial_price // ONE
        self.steth.mint(self.deployer.address, seed_wst, from_=self.deployer)
        self.steth.approve(self.wsteth.address, seed_wst, from_=self.deployer)
        self.wsteth.wrap(seed_wst, from_=self.deployer)
        got_wst = self.wsteth.balanceOf(self.deployer.address)
        mint_erc20(self.ldo, self.deployer.address, seed_ldo)
        self.ldo.approve(pool_addr, seed_ldo, from_=self.deployer)
        self.wsteth.approve(pool_addr, got_wst, from_=self.deployer)
        self.pool.add_liquidity([seed_ldo, got_wst], 0, from_=self.deployer)
        self.ext_lp = IERC20(pool_addr).balanceOf(self.deployer.address)  # deployer's seed LP (external removes drain it)

        # ---- CoW stubs + Order sample + AmountConverter ----
        self.settlement = CoWSwapSettlementStub.deploy(from_=self.deployer)
        # relayer manager = deployer so the test can call relayer.fill(order)
        self.relayer = CoWSwapVaultRelayerStub.deploy(self.deployer, self.deployer, from_=self.deployer)
        domain = self.settlement.domainSeparator()
        self.order_sample = Order.deploy(self.admin, self.treasury, self.relayer, domain, from_=self.deployer)
        self.amount_converter = AmountConverter.deploy(
            self.oracle, [self.steth.address], [self.ldo.address], False, from_=self.deployer)

        # ---- revenue sources: REAL StakingRevenueSource driven via the rebase callback path ----
        # Out-of-scope Lido infra (locator + staking router) are stubbed; the source itself, its
        # share->stETH->USD accrual, and the oracle conversion are real. One locator/router serves all.
        self.staking_router = StakingRouterStub.deploy(from_=self.deployer)
        self.staking_router.setFeeDistribution(0, 1, 1, from_=self.deployer)  # treasury gets 100% of fee shares
        self.locator = LidoLocatorStub.deploy(from_=self.deployer)
        self.locator.setLido(self.steth.address, from_=self.deployer)
        self.locator.setStakingRouter(self.staking_router.address, from_=self.deployer)
        self.locator.setPostTokenRebaseReceiver(self.deployer.address, from_=self.deployer)
        self.price_unit = self.oracle.PRICE_UNIT()
        self.report_ts = 0
        self.sources = []
        self.rev_cum = {}
        for _ in range(2):
            s = StakingRevenueSource.deploy(self.oracle.address, self.locator.address, from_=self.deployer)
            self.sources.append(s)
            self.rev_cum[s.address] = 0
            _target = 50_000 * ONE
            if _target > 0:
                _steth_usd = self.oracle.getUsdPrices(self.steth.address, self.steth.address)[0]
                _shares = self.steth.getSharesByPooledEth(_target * self.price_unit // _steth_usd)
                if _shares > 0:
                    self.report_ts += 1
                    s.pushTokenRate(self.report_ts, 0, 0, 0, 0, 0, _shares, from_=self.deployer)
                    s.convertPendingRevenueToUSD(from_=self.keeper)
            self.rev_cum[s.address] = s.getCumulativeRevenueUSD()

        # ---- executor ----
        self.executor = BuybackExecutor.deploy(
            BuybackExecutor.InitParams(
                admin=self.admin.address, treasury=self.treasury.address,
                wstEth=self.wsteth.address, ldo=self.ldo.address,
                oracleRouter=self.oracle.address, curvePoolAndToken=pool_addr,
                poolPriceDivergenceToleranceBps=DIV_TOL_BPS,
                minAllowedOrderAmount=MIN_ORDER, maxAllowedOrderAmount=MAX_ORDER,
                minDepositValueUsd=MIN_DEPOSIT_USD, maxDepositValueUsd=MAX_DEPOSIT_USD,
                poolBootstrapMinTvlUsd=BOOTSTRAP_TVL),
            from_=self.deployer)

        # ---- allocator ----
        self.allocator = BuybackAllocator.deploy(
            BuybackAllocator.ConstructorParams(
                admin=self.admin.address, treasury=self.treasury.address,
                stEth=self.steth.address, oracleRouter=self.oracle.address,
                executor=self.executor.address,
                dailyCapUSD=DAILY_CAP, yearlyCapUSD=YEARLY_CAP, reserveDailyRateUSD=RESERVE_RATE,
                minStEthPriceUSD=MIN_STETH_PRICE, minSpendPerCallUSD=MIN_SPEND, surplusShareBP=SURPLUS_BP,
                revenueSources=[s.address for s in self.sources]),
            from_=self.deployer)

        # ---- Stonks: treasury-mode (receiver=treasury) and LP-mode (receiver=executor) ----
        self.stonks_treasury = Stonks.deploy(
            Stonks.InitParams(
                admin=self.admin.address, agent=self.treasury.address, manager=self.executor.address,
                tokenFrom=self.steth.address, tokenTo=self.ldo.address,
                amountConverter=self.amount_converter.address, orderSample=self.order_sample.address,
                orderDurationInSeconds=ORDER_DURATION, marginInBasisPoints=100,
                priceToleranceInBasisPoints=200, maxImprovementInBasisPoints=2**256 - 1,
                allowPartialFill=True, receiver=self.treasury.address),
            from_=self.deployer)
        self.stonks_lp = Stonks.deploy(
            Stonks.InitParams(
                admin=self.admin.address, agent=self.treasury.address, manager=self.executor.address,
                tokenFrom=self.steth.address, tokenTo=self.ldo.address,
                amountConverter=self.amount_converter.address, orderSample=self.order_sample.address,
                orderDurationInSeconds=ORDER_DURATION, marginInBasisPoints=100,
                priceToleranceInBasisPoints=200, maxImprovementInBasisPoints=2**256 - 1,
                allowPartialFill=True, receiver=self.executor.address),
            from_=self.deployer)

        # ---- roles + mode + activation ----
        self.executor.grantRole(self.executor.ALLOCATOR_ROLE(), self.allocator.address, from_=self.admin)
        self.executor.grantRole(self.executor.MANAGER_ROLE(), self.admin.address, from_=self.admin)
        self.executor.grantRole(self.executor.EMERGENCY_ROLE(), self.admin.address, from_=self.admin)
        # accounts holding EVERY role on a contract EXCEPT the one under test, for per-role isolation:
        # a function gated on role X still reverts (naming X) when called by an account that has all the
        # OTHER roles. DA=DEFAULT_ADMIN_ROLE, MGR=MANAGER_ROLE, EMG=EMERGENCY_ROLE.
        DA = self.executor.DEFAULT_ADMIN_ROLE()
        MGR = self.executor.MANAGER_ROLE()
        EMG = self.executor.EMERGENCY_ROLE()
        self.exec_no_da = chain.accounts[4]    # executor: MGR+EMG, no DA
        self.exec_no_mgr = chain.accounts[5]   # executor: DA+EMG, no MGR
        self.exec_no_emg = chain.accounts[6]   # executor: DA+MGR, no EMG
        self.alloc_no_da = chain.accounts[7]   # allocator: MGR, no DA
        self.alloc_no_mgr = chain.accounts[8]  # allocator: DA, no MGR
        for r in (MGR, EMG):
            self.executor.grantRole(r, self.exec_no_da.address, from_=self.admin)
        for r in (DA, EMG):
            self.executor.grantRole(r, self.exec_no_mgr.address, from_=self.admin)
        for r in (DA, MGR):
            self.executor.grantRole(r, self.exec_no_emg.address, from_=self.admin)
        self.allocator.grantRole(MGR, self.alloc_no_da.address, from_=self.admin)
        self.allocator.grantRole(DA, self.alloc_no_mgr.address, from_=self.admin)
        # NOTE: the executor's public setter is `setStonks(address)` — the operating mode (LP vs
        # treasury) is DERIVED from the new Stonks' receiver, not passed explicitly. The emitted
        # event keeps the older wording (`StonksAndOperatingModeSet`).
        self.executor.setStonks(self.stonks_treasury.address, from_=self.admin)
        self.lp_mode = False
        self.allocator.activate(from_=self.admin)

        # fund the allocator with stETH
        self.steth.mint(self.allocator.address, 2000 * ONE, from_=self.deployer)


        # ---- shadow ----
        self.activation_ts = self.allocator.activationTS()
        self.last_total_revenue = self.allocator.lastTotalRevenueUSD()
        self.budget_usd = self.allocator.budgetUSD()
        self.reserve_anchor_ts = self.allocator.reserveAnchorTS()
        self.baseline_total_shares = self.steth.getTotalShares()
        self.paused = False
        self.max_daily_end = self.allocator.daily().endTS
        self.max_yearly_end = self.allocator.yearly().endTS
        self._crossed_multiday = False  # set once a multi-day warp is observed to advance the reserve
        # ---- lifecycle / leaked-state shadows ----
        self.pending_order = None
        self.stonks_sig_paused = {self.stonks_treasury.address: False, self.stonks_lp.address: False}
        self.feed_enabled = {self.steth.address: True, self.ldo.address: True}
        # ---- model-based allocator shadow (seeded from chain here in the hook; flows never read) ----
        self.surplus_share_bp = self.allocator.surplusShareBP()
        self.reserve_rate = self.allocator.reserveDailyRateUSD()
        self.daily_cap = self.allocator.dailyCapUSD()
        self.yearly_cap = self.allocator.yearlyCapUSD()
        self.min_steth_price = self.allocator.minStEthPriceUSD()
        self.min_spend = self.allocator.minSpendPerCallUSD()
        d0 = self.allocator.daily()
        y0 = self.allocator.yearly()
        self.daily_spent, self.daily_end = d0.spentUSD, d0.endTS
        self.yearly_spent, self.yearly_end = y0.spentUSD, y0.endTS
        self.pending_steth = {s.address: 0 for s in self.sources}  # all converted in the seed loop above
        # global stETH model: exact totals from chain, per-account shares tracked precisely from here on
        _acct = [self.allocator.address, self.executor.address, self.stonks_treasury.address,
                 self.stonks_lp.address, self.treasury.address, self.deployer.address,
                 self.wsteth.address, self.pool.address]
        self.st = StEthShadow(
            total_shares=self.steth.getTotalShares(), total_pooled=self.steth.getTotalPooledEther(),
            shares={a: self.steth.sharesOf(a) for a in _acct})
        # ---- executor/order config + flags + roles (seeded from chain here; flows never read) ----
        self.exec_min_order = self.executor.minAllowedOrderAmount()
        self.exec_max_order = self.executor.maxAllowedOrderAmount()
        self.exec_min_deposit = self.executor.minDepositValueUsd()
        self.exec_max_deposit = self.executor.maxDepositValueUsd()
        self.exec_div_tol = self.executor.poolPriceDivergenceToleranceBps()
        self.exec_bootstrap_tvl = self.executor.poolBootstrapMinTvlUsd()
        self.creation_paused = {self.stonks_treasury.address: False, self.stonks_lp.address: False}
        self.da_role = self.executor.DEFAULT_ADMIN_ROLE()
        self.mgr_role = self.executor.MANAGER_ROLE()
        self.emg_role = self.executor.EMERGENCY_ROLE()
        self.last_order = self.executor.lastOrderAddress()
        self.last_order_valid_to = self.executor.lastOrderValidTo()
        self.lp_balance = self.executor.getLpTokenBalance()
        # plain LDO / wstETH balances per tracked account (flows update from known amounts / events)
        self.ldo_bal = {a: self.ldo.balanceOf(a) for a in _acct}
        self.wsteth_bal = {a: self.wsteth.balanceOf(a) for a in _acct}

    def post_invariants(self) -> None:
        # A hook may NOT write shadow state -- the flows maintain the whole model themselves
        # (allocator accounting, the global stETH totals, and the per-account shares/balances routed
        # through onStEthAllocated / placeOrder / fill / sweep / add-remove-liquidity), reconciled vs
        # chain by the invariants. This hook only advances time. (chain.mine is not a self-write;
        # reading self.pending_order is fine.)
        # When a LIVE order is tracked, mostly take SMALL time steps so it survives the ~1800s validTo
        # long enough for flow_cow_settle to be picked and fill it; 1-in-5 still lets it expire (so the
        # OrderExpired settle path is exercised too).
        order_live = self.pending_order is not None and \
            chain.blocks["latest"].timestamp < self.pending_order.valid_to
        if order_live:
            chain.mine(lambda x: x + random_int(1, 15))
            return
        # idiomatic probabilistic RELATIVE time advance: a mix of sub-day and multi-day jumps so the
        # daily/yearly windows and reserve accrual keep crossing day boundaries.
        if random_int(0, 2) == 0:
            if random_int(0, 3) == 0:
                chain.mine(lambda x: x + random_int(DAY + 1, 5 * DAY))  # multi-day (crosses boundaries)
            else:
                chain.mine(lambda x: x + random_int(1, DAY - 1))        # sub-day

    def post_sequence(self) -> None:
        logger.info(f"budget={self.allocator.budgetUSD()} lp_mode={self.lp_mode} "
                    f"lp_bal={self.executor.getLpTokenBalance()}")



    # ============================ FLOWS ============================

    @flow()
    def flow_warp(self) -> None:
        # keep a live order fillable (small step) 4-in-5; otherwise the usual relative advance
        order_live = self.pending_order is not None and \
            chain.blocks["latest"].timestamp < self.pending_order.valid_to
        if order_live:
            chain.mine(lambda x: x + random_int(1, 15))
            logger.info("flow_warp: small step to keep a live order fillable")
            return
        # RELATIVE advance via the wake idiom; mix sub-day and multi-day to keep crossing boundaries
        chain.mine(lambda x: x + random_int(1, 3 * DAY))
        logger.info("flow_warp: advanced time by a small relative amount")

    @flow()
    def flow_big_warp(self) -> None:
        # an occasional longer gap (up to ~2 weeks) — realistic for a treasury buyback's cadence —
        # to keep crossing daily/weekly window boundaries; yearly windows roll cumulatively. Bounded
        # so a full run never compresses 80 years and trips the uint32 validTo limit.
        order_live = self.pending_order is not None and \
            chain.blocks["latest"].timestamp < self.pending_order.valid_to
        if order_live:
            chain.mine(lambda x: x + random_int(1, 15))
            logger.info("flow_big_warp: small step to keep a live order fillable")
            return
        chain.mine(lambda x: x + random_int(DAY, 14 * DAY))
        logger.info("flow_big_warp: jumped time forward by an occasional longer gap")

    @flow()
    def flow_set_steth_price(self) -> None:
        # independent stETH feed move (one tx); the LDO feed has its own flow. MOSTLY a small relative
        # drift (+-5%) so a freshly placed order can still settle within the 2% fill tolerance (the
        # lifecycle measurement) -- a fresh wide-range jump every flow would teleport the price and make
        # every fill reject. Occasionally (~3-in-10) a full-range jump exercises the allocator's
        # price-dependent rare statuses. The price is shadow-driven; the feed<->oracle agreement is
        # checked by invariant_price_feed_sync.
        roll = random_int(0, 9)
        if roll <= 2:
            new = random_int(500, 6000) * ONE
        else:
            new = self.price_steth * (10000 + random_int(-500, 500)) // 10000
        # clamp to the feed range and align to 8-decimal feed precision (so the oracle round-trips exactly)
        self.price_steth = (min(max(new, 500 * ONE), 6000 * ONE) // 10**10) * 10**10
        self.feed_registry.setFeed(
            self.steth.address, USD,
            ChainlinkFeedRegistryStub.FeedStub(
                aggregator=self.feed_registry.address, roundId=1, answeredInRound=1,
                decimals=8, startedAt=0, updatedAt=chain.blocks["latest"].timestamp, answer=self.price_steth // 10**10),
            from_=self.deployer)
        logger.info("flow_set_steth_price: updated steth feed price")

    @flow()
    def flow_set_ldo_price(self) -> None:
        # independent LDO feed move (one tx); the stETH feed has its own flow. MOSTLY a small relative
        # drift (+-5%) so placed orders can settle within tolerance (see flow_set_steth_price). Biases:
        # 1-in-10 park at exactly 1.0, 2-in-10 a
        # full-range jump for wide price coverage.
        roll = random_int(0, 9)
        if roll == 0:
            new = ONE
        elif roll <= 2:
            new = random_int(1, 50) * 10**17  # 0.1 .. 5.0
        else:
            new = self.price_ldo * (10000 + random_int(-500, 500)) // 10000  # +-5% gradual drift
        self.price_ldo = (min(max(new, 10**17), 5 * 10**18) // 10**10) * 10**10
        self.feed_registry.setFeed(
            self.ldo.address, USD,
            ChainlinkFeedRegistryStub.FeedStub(
                aggregator=self.feed_registry.address, roundId=1, answeredInRound=1,
                decimals=8, startedAt=0, updatedAt=chain.blocks["latest"].timestamp, answer=self.price_ldo // 10**10),
            from_=self.deployer)
        logger.info("flow_set_ldo_price: updated ldo feed price")

    @flow()
    def flow_rebase(self) -> str | None:
        supply = self.st.total_pooled  # SHADOW pooled-ether (== chain, checked by invariant_steth_model)
        if supply == 0:
            return "supply is zero"
        delta = random_int(-int(supply // 50), int(supply // 20))
        self.steth.rebase(delta, from_=self.deployer)  # the one tx
        # inline stETH rebase: pooled ether moves, shares fixed, floored at 1 (MigratedStETH)
        if delta >= 0:
            self.st.total_pooled += delta
        else:
            _drop = -delta
            self.st.total_pooled = 1 if _drop >= self.st.total_pooled else self.st.total_pooled - _drop
        logger.info("flow_rebase: rebased steth pooled ether")

    @flow()
    def flow_push_token_rate(self) -> str | None:
        # STEP 1 of revenue accrual (one tx): push a rate report -> grows the source's pending stEth
        # bucket. Cumulative (and so rev_cum) is UNCHANGED until flow_convert_revenue realizes it.
        # READING-FREE: size the report from the shadow price + stETH model; with the test's fee config
        # (treasury 100%) StakingRevenueSource adds getPooledEthByShares(shares) to its pending bucket.
        if not self.feed_enabled[self.steth.address]:
            return "steth feed off"  # the source needs the live stEth/USD price only to SIZE the report
        s = self.sources[random_int(0, len(self.sources) - 1)]
        target = random_int(0, 200_000 * ONE)
        if target == 0:
            return "zero target"
        steth_usd = (self.price_steth // 10**10) * 10**10
        shares = (target * self.price_unit // steth_usd) * self.st.total_shares // self.st.total_pooled
        if shares == 0:
            return "zero shares"
        self.report_ts += 1
        s.pushTokenRate(self.report_ts, 0, 0, 0, 0, 0, shares, from_=self.deployer)
        self.pending_steth[s.address] += shares * self.st.total_pooled // self.st.total_shares  # treasuryStEth
        logger.info("flow_push_token_rate: pushed a token-rate report (pending revenue grew)")

    @flow()
    def flow_convert_revenue(self) -> str | None:
        # STEP 2 of revenue accrual (one tx): realize a source's pending bucket into cumulative USD.
        # READING-FREE: model convertPendingRevenueToUSD -> revenueUSD = pending * stEthUsdPrice /
        # PRICE_UNIT, cumulative += revenueUSD, pending = 0. No-op on-chain (and in the model) if
        # nothing pending; reverts if the feed is off while pending > 0, so skip when the feed is down.
        if not self.feed_enabled[self.steth.address]:
            return "steth feed off"
        s = self.sources[random_int(0, len(self.sources) - 1)]
        s.convertPendingRevenueToUSD(from_=self.keeper)
        pending = self.pending_steth[s.address]
        if pending > 0:
            steth_usd = (self.price_steth // 10**10) * 10**10
            self.rev_cum[s.address] += pending * steth_usd // self.price_unit
            self.pending_steth[s.address] = 0
        logger.info("flow_convert_revenue: converted a source's pending revenue to USD")

    @flow()
    def flow_fund_allocator(self) -> None:
        amt = random_int(ONE, 500 * ONE)
        self.steth.mint(self.allocator.address, amt, from_=self.deployer)
        # inline stETH mint (shares at the pre-mint rate, MigratedStETH); tracks allocator + globals
        _minted = amt * self.st.total_shares // self.st.total_pooled
        self.st.total_pooled += amt
        self.st.total_shares += _minted
        self.st.shares[self.allocator.address] = self.st.shares.get(self.allocator.address, 0) + _minted
        logger.info("flow_fund_allocator: minted steth to the allocator")

    @flow()
    def flow_allocate(self) -> str | None:
        # READING-FREE: everything below is predicted from the Python shadow + the stETH
        # model -- no allocator/stETH view reads. allocate() runs at latest+1, the timestamp the
        # contract will see. invariant_budget_sync / _config_sync / _steth_model reconcile shadow==chain.
        now = chain.blocks["latest"].timestamp + 1
        # ---- _checkpoint: budgetDelta = (totalRev - baseline - reserve) * surplusShareBP / 1e4 ----
        reserve = 0
        if now >= self.reserve_anchor_ts:
            reserve = self.reserve_rate * ((now - self.reserve_anchor_ts) // DAY + 1)
        if self.reserve_rate > 0 and now - self.reserve_anchor_ts >= DAY:
            self._crossed_multiday = True
            assert reserve >= 2 * self.reserve_rate, f"multi-day reserve {reserve} < 2*rate {2*self.reserve_rate}"
        total_rev = sum(self.rev_cum[s.address] for s in self.sources)
        surplus = total_rev - self.last_total_revenue - reserve
        q = (abs(surplus) * self.surplus_share_bp) // MAX_BASIS_POINTS  # Solidity truncates toward zero
        delta = q if surplus >= 0 else -q
        new_budget = self.budget_usd + delta

        # ---- _spendable, modeled from shadow primitives ----
        AS = BuybackAllocator.AllocationStatus
        available = new_budget if new_budget > 0 else 0  # _clampBudget(budget after checkpoint)
        daily_spent = self.daily_spent if now < self.daily_end else 0  # _windowSpent resets by time
        yearly_spent = self.yearly_spent if now < self.yearly_end else 0
        daily_unspent = self.daily_cap - daily_spent if self.daily_cap > daily_spent else 0  # saturatedSub
        yearly_unspent = self.yearly_cap - yearly_spent if self.yearly_cap > yearly_spent else 0
        # oracle stETH/USD as the router returns it (8-dec feed truncation); a disabled feed -> price 0
        price = (self.price_steth // 10**10) * 10**10 if self.feed_enabled[self.steth.address] else 0
        bal = self.st.shares.get(self.allocator.address, 0) * self.st.total_pooled // self.st.total_shares  # exact (totals + allocator shares)
        if available == 0:
            pred_status, pred_usd, pred_steth = AS.NoAvailableBudget, 0, 0
        elif price == 0:
            pred_status, pred_usd, pred_steth = AS.QuoteUnavailable, 0, 0
        elif price < self.min_steth_price:
            pred_status, pred_usd, pred_steth = AS.StEthPriceBelowMin, 0, 0
        else:
            su = min(available, yearly_unspent, daily_unspent)
            if su == 0:
                pred_status, pred_usd, pred_steth = AS.WindowCapReached, 0, 0
            else:
                sstEth = min(su * ONE // price, bal)  # mulDiv(su, PRICE_UNIT, price), then balance cap
                su2 = sstEth * price // ONE
                if su2 < self.min_spend:
                    pred_status, pred_usd, pred_steth = AS.AllocationBelowMin, 0, 0
                else:
                    pred_status, pred_usd, pred_steth = AS.Eligible, su2, sstEth
        eligible = pred_status == AS.Eligible

        if eligible and self.paused:
            # allocate -> onStEthAllocated is whenNotPaused -> the whole tx reverts (no state change)
            with must_revert(Error("Pausable: paused")):
                self.allocator.allocate(from_=self.keeper)
            return "eligible but paused"

        tx = self.allocator.allocate(from_=self.keeper)
        # checkpoint always applies -> revenue baseline + reserve anchor advance (anchor = nextDay(now))
        self.last_total_revenue = total_rev
        self.reserve_anchor_ts = (now // DAY) * DAY + DAY

        if eligible:
            allocated = [e for e in tx.events if isinstance(e, BuybackAllocator.Allocated)]
            assert len(allocated) == 1, "expected exactly one Allocated event"
            assert allocated[0].spendUSD == pred_usd and allocated[0].spendStEth == pred_steth, \
                f"Allocated ({allocated[0].spendUSD},{allocated[0].spendStEth}) != model ({pred_usd},{pred_steth})"
            # spend: budget -= spend; roll both windows (only on an eligible allocate); the allocator
            # transfers pred_steth to the executor (model it so the allocator's shares stay exact).
            self.budget_usd = new_budget - pred_usd
            if now >= self.yearly_end:
                self.yearly_end = self.activation_ts + ((now - self.activation_ts) // YEAR + 1) * YEAR
                self.yearly_spent = 0
            self.yearly_spent += pred_usd
            if now >= self.daily_end:
                self.daily_end = self.activation_ts + ((now - self.activation_ts) // DAY + 1) * DAY
                self.daily_spent = 0
            self.daily_spent += pred_usd
            # inline stETH transfer: moves getSharesByPooledEth(pred_steth) shares (MigratedStETH)
            _moved = pred_steth * self.st.total_shares // self.st.total_pooled
            self.st.shares[self.allocator.address] = self.st.shares.get(self.allocator.address, 0) - _moved
            self.st.shares[self.executor.address] = self.st.shares.get(self.executor.address, 0) + _moved
            # ---- onStEthAllocated (BuybackExecutor.sol): runs inside allocate, AFTER the transfer in ----
            active = self.stonks_lp.address if self.lp_mode else self.stonks_treasury.address
            # (1) sweep an expired tracked order first: recoverTokenFrom transfers its BALANCE (a wei
            # amount) -> the active Stonks, moving getSharesByPooledEth(balance) shares (a round-trip
            # that leaves a wei of share-dust in the order), not all the order's shares.
            if self.last_order != Address(0) and now > self.last_order_valid_to:
                _resid = self.st.shares.get(self.last_order, 0) * self.st.total_pooled // self.st.total_shares
                if _resid >= 10:
                    _mv = _resid * self.st.total_shares // self.st.total_pooled
                    self.st.shares[active] = self.st.shares.get(active, 0) + _mv
                    self.st.shares[self.last_order] = self.st.shares.get(self.last_order, 0) - _mv
                self.last_order = Address(0)
                self.last_order_valid_to = 0
            # (2) free stETH: treasury mode = the whole executor balance; LP mode = saturating
            #     exec - ldoInStEth - activeStonksBal - liveOrderBal (post-sweep). Feed off + LDO held -> 0.
            exec_bal = self.st.shares.get(self.executor.address, 0) * self.st.total_pooled // self.st.total_shares
            if self.lp_mode:
                ldo_e = self.ldo_bal.get(self.executor.address, 0)
                if ldo_e > 0 and not (self.feed_enabled[self.steth.address] and self.feed_enabled[self.ldo.address]):
                    free = 0  # _tryGetLdoStEthUsdPrices invalid -> _computeLpModeFreeStEth returns 0
                else:
                    ldo_in_steth = ldo_e * ((self.price_ldo // 10**10) * 10**10) // ((self.price_steth // 10**10) * 10**10) if ldo_e > 0 else 0
                    stonks_bal = self.st.shares.get(active, 0) * self.st.total_pooled // self.st.total_shares
                    order_bal = (self.st.shares.get(self.last_order, 0) * self.st.total_pooled // self.st.total_shares) if self.last_order != Address(0) else 0
                    free = max(0, max(0, max(0, exec_bal - ldo_in_steth) - stonks_bal) - order_bal)
                to_sell = free // 2
            else:
                free = exec_bal
                to_sell = free
            # (3) forward toSell to the active Stonks iff toSell >= minOrder; AllocationProcessed
            #     verifies the model. free/forwarded are share-DERIVED (the executor balance sits on
            #     multi-hop routing -- allocate-in, LP wrap, donations -- so it carries a few wei of
            #     share-rounding dust, same as the Stonks/Order/treasury). Verify within that band, and
            #     drive the ACTUAL share move from the event's forwardedToStonks (chain truth, a receipt
            #     read) so the shadow tracks the chain exactly rather than the dust-prone prediction.
            proc = [e for e in tx.events if isinstance(e, BuybackExecutor.AllocationProcessed)]
            assert len(proc) == 1, "expected exactly one AllocationProcessed event"
            _fdust = STETH_DUST + 256 * (self.st.total_pooled // self.st.total_shares)
            assert abs(proc[0].freeStEth - free) <= _fdust, f"onStEthAllocated free {proc[0].freeStEth} != model {free}"
            _model_fwd = to_sell if to_sell >= self.exec_min_order else 0
            assert abs(proc[0].forwardedToStonks - _model_fwd) <= _fdust, \
                f"forwarded {proc[0].forwardedToStonks} != model {_model_fwd}"
            forwarded = proc[0].forwardedToStonks
            if forwarded > 0:
                _f = forwarded * self.st.total_shares // self.st.total_pooled
                self.st.shares[self.executor.address] = self.st.shares.get(self.executor.address, 0) - _f
                self.st.shares[active] = self.st.shares.get(active, 0) + _f
        else:
            skipped = [e for e in tx.events if isinstance(e, BuybackAllocator.AllocationSkipped)]
            assert len(skipped) == 1 and skipped[0].reason == pred_status, \
                f"AllocationSkipped reason {skipped[0].reason if skipped else None} != model {pred_status}"
            self.budget_usd = new_budget
        logger.info("flow_allocate: ran allocate and synced budget")

    @flow()
    def flow_place_order(self) -> str | None:
        # READING-FREE: predict from the shadow (the executor/order plumbing is resynced each flow in
        # post_invariants). placeOrder runs at latest+1; min/max order, active Stonks, order tracking
        # and the Stonks stETH balance all come from the shadow. The new order address / sellAmount /
        # minBuy are read back from the receipt (tx.events/return -- allowed), which verifies the model.
        now = chain.blocks["latest"].timestamp + 1
        min_order = self.exec_min_order
        max_order = self.exec_max_order
        active = self.stonks_lp.address if self.lp_mode else self.stonks_treasury.address
        tracked = self.last_order
        valid_to = self.last_order_valid_to
        if self.paused:
            # whenNotPaused on placeOrder fires first -> the pause guard is the ONLY possible cause
            with must_revert(Error("Pausable: paused")):
                self.executor.placeOrder(from_=self.keeper)
            return "paused"
        if tracked != Address(0) and now <= valid_to:
            with must_revert(BuybackExecutor.LiveOrderInPlace):
                self.executor.placeOrder(from_=self.keeper)
            return "live order in place"
        if not (self.feed_enabled[self.steth.address] and self.feed_enabled[self.ldo.address]):
            # placeOrder's estimateTradeOutput reads the oracle (reverting while a feed is down) BEFORE
            # the Stonks creation-pause check, so skip placement entirely during an outage.
            return "feed disabled"
        if self.creation_paused[active]:
            # fund Stonks above the min so the executor reaches Stonks.placeOrderWithAmount (not
            # InsufficientStonksBalance); that call reverts with the Stonks creation-pause (Pausable).
            _amt = min_order + ONE
            self.steth.mint(active, _amt, from_=self.deployer)
            _minted = _amt * self.st.total_shares // self.st.total_pooled  # shares at the PRE-mint rate
            self.st.total_pooled += _amt
            self.st.total_shares += _minted
            self.st.shares[active] = self.st.shares.get(active, 0) + _minted  # the funded Stonks keeps it
            with must_revert(Error("Pausable: paused")):
                self.executor.placeOrder(from_=self.keeper)
            return "stonks creation paused"
        # post-sweep Stonks balance via shares: placeOrder sweeps an expired tracked order's residual
        # (>=10 wei) back to Stonks before sizing. getPooledEthByShares(shares) = shares*pooled//total.
        post_sweep_shares = self.st.shares.get(active, 0)
        if tracked != Address(0) and now > valid_to:
            residual = self.st.shares.get(tracked, 0) * self.st.total_pooled // self.st.total_shares
            if residual >= 10:
                post_sweep_shares += residual * self.st.total_shares // self.st.total_pooled
        sell = min(post_sweep_shares * self.st.total_pooled // self.st.total_shares, max_order)
        if sell < min_order:
            with must_revert(BuybackExecutor.InsufficientStonksBalance):
                self.executor.placeOrder(from_=self.keeper)
            return "sell below min order"
        tx = self.executor.placeOrder(from_=self.keeper)  # the one state-changing tx -> runs at `now`
        order = tx.return_value
        placed = [e for e in tx.events if isinstance(e, BuybackExecutor.OrderPlaced)]
        assert len(placed) == 1, "expected exactly one OrderPlaced event"
        assert placed[0].order == order and order != Address(0)
        # sell is PREDICTED from the shadow Stonks balance, which carries a few wei of lifecycle dust
        # (see invariant_steth_model), so the event sellAmount can differ by that dust -- assert within
        # it. The shadow funding below uses the EVENT amount (chain truth) so funding stays exact.
        _esell = placed[0].sellAmount
        assert abs(_esell - sell) <= STETH_DUST + 256 * (self.st.total_pooled // self.st.total_shares), \
            f"OrderPlaced.sellAmount {_esell} != model {sell} (beyond dust)"
        assert placed[0].minBuyAmount > 0, "OrderPlaced.minBuyAmount should be positive"
        # apply the executor routing to the shadow (only on this SUCCESS path -- the must_revert paths
        # above roll the whole tx back). placeOrder first SWEEPS an expired tracked order (residual ->
        # active Stonks, order.stonks == active when one is tracked), then funds the new Order with the
        # event's sellAmount (chain truth, so the Stonks share accounting stays aligned with chain).
        if tracked != Address(0) and now > valid_to:
            _resid = self.st.shares.get(tracked, 0) * self.st.total_pooled // self.st.total_shares
            if _resid >= 10:  # recoverTokenFrom moves getSharesByPooledEth(balance) shares (round-trip dust stays)
                _mv = _resid * self.st.total_shares // self.st.total_pooled
                self.st.shares[active] = self.st.shares.get(active, 0) + _mv
                self.st.shares[tracked] = self.st.shares.get(tracked, 0) - _mv
        _funded = _esell * self.st.total_shares // self.st.total_pooled  # getSharesByPooledEth(sellAmount)
        self.st.shares[active] = self.st.shares.get(active, 0) - _funded
        self.st.shares[order] = self.st.shares.get(order, 0) + _funded
        order_valid_to = now + ORDER_DURATION
        self.last_order = order
        self.last_order_valid_to = order_valid_to
        # ---- hand the placement snapshot to flow_cow_settle (delay + price-drift measurement) ----
        pst = (self.price_steth // 10**10) * 10**10
        pld = (self.price_ldo // 10**10) * 10**10
        self.pending_order = PendingOrder(
            address=order, valid_to=order_valid_to, placed_ts=now,
            price_steth=pst, price_ldo=pld, ratio=pst * ONE // pld,
            sell_amount=_esell, min_buy=placed[0].minBuyAmount,
            receiver=(self.executor.address if self.lp_mode else self.treasury.address),
        )
        logger.info("flow_place_order: placed a new order")

    @flow()
    def flow_cow_settle(self) -> str | None:
        """Settle the order placed by flow_place_order (state handed over via self.pending_order),
        measuring the elapsed delay and the stEth/LDO price drift since placement and predicting the
        fill outcome. The order is ADVISORY: reconcile against the live executor tracking, since an
        intervening place/allocate/switch may have swept or abandoned it. Predicts in Order
        .isValidSignature's revert order: expired -> signatures-paused -> price-tolerance, then fills
        (relayer.fill -> the genuine ERC1271 path -> pulls the FULL sell amount to AGENT) and delivers
        the bought LDO to the receiver. One state-changing tx: the fill itself."""
        # READING-FREE: reconcile the advisory pending_order against the shadow's resynced order
        # tracking; predict expiry / sig-paused / feed-disabled / price-drift purely from the shadow.
        po = self.pending_order
        if po is None or self.last_order == Address(0) or self.last_order != po.address:
            self.pending_order = None
            return "no live order tracked"
        now = chain.blocks["latest"].timestamp + 1  # relayer.fill runs at latest+1
        assert now - po.placed_ts >= 0  # measured delay since placement
        # (1) EXPIRED: validTo strictly in the past -> isValidSignature reverts first of all.
        if now > po.valid_to:
            with must_revert(Order.OrderExpired):
                self.relayer.fill(IOrder(po.address), from_=self.deployer)
            self.pending_order = None
            logger.info("flow_cow_settle: order expired -> fill reverts OrderExpired")
            return "expired"
        # (2) SIGNATURES GLOBALLY PAUSED on the order's (current active) Stonks -> next revert checked.
        active = self.stonks_lp.address if self.lp_mode else self.stonks_treasury.address
        if self.stonks_sig_paused[active]:
            with must_revert(Order.SignaturesGloballyPaused):
                self.relayer.fill(IOrder(po.address), from_=self.deployer)
            logger.info("flow_cow_settle: signatures paused -> fill reverts SignaturesGloballyPaused")
            return "signatures paused"  # leave pending: a later unpause can still fill before expiry
        # (3) FEED OUTAGE: the fill's estimateTradeOutput reads the oracle, which reverts while a feed
        # is down -> skip rather than fill (the outage branch is asserted elsewhere).
        if not (self.feed_enabled[self.steth.address] and self.feed_enabled[self.ldo.address]):
            return "feed disabled"
        # (4) PRICE DRIFT: the order locked its buy amount at the placement stEth/LDO ratio; the fill
        # re-estimates at the CURRENT shadow ratio and rejects a shortfall beyond the 2% priceTolerance.
        # estimateTradeOutput has no time/EMA term, so the outcome is purely the ratio change. Fill the
        # clearly-inside band (shortfall <= 1.5%) and reject the clearly-outside band (>= 5% drop); skip
        # the 1.5%..5% band that straddles the 2% threshold (the +-2-wei mulDiv knife edge).
        pst = (self.price_steth // 10**10) * 10**10
        pld = (self.price_ldo // 10**10) * 10**10
        ratio_now = pst * ONE // pld
        ratio_placed = po.ratio
        if ratio_now * 1000 >= ratio_placed * 985:  # shortfall <= 1.5% -> safely inside the 2% tolerance
            # the relayer pulls the FIXED sellAmount; a negative rebase can shrink the order's stETH
            # below it -> the pull would revert BALANCE_EXCEEDED. Predict the order balance from shadow.
            order_bal = self.st.shares.get(po.address, 0) * self.st.total_pooled // self.st.total_shares
            if order_bal < po.sell_amount:
                return "order rebased below its sell amount"
            self.relayer.fill(IOrder(po.address), from_=self.deployer)  # the one state-changing tx
            # relayer stub: safeTransferFrom(order, AGENT=treasury, sellAmount) -- a FIXED sellAmount
            # pull, moving getSharesByPooledEth(sellAmount) shares exactly.
            _moved = po.sell_amount * self.st.total_shares // self.st.total_pooled
            self.st.shares[po.address] = self.st.shares.get(po.address, 0) - _moved
            self.st.shares[self.treasury.address] = self.st.shares.get(self.treasury.address, 0) + _moved
            mint_erc20(self.ldo, po.receiver, po.min_buy)  # deliver the bought LDO (counterparty side)
            self.ldo_bal[po.receiver] = self.ldo_bal.get(po.receiver, 0) + po.min_buy
            self.pending_order = None
            logger.info("flow_cow_settle: filled the order at an acceptable price")
            return None
        if ratio_now * 100 <= ratio_placed * 95:  # >= 5% drop -> well past the 2% tolerance
            with must_revert(Order.PriceShortfallExceedsTolerance):
                self.relayer.fill(IOrder(po.address), from_=self.deployer)
            logger.info("flow_cow_settle: fill rejected on price shortfall")
            return "price shortfall"  # leave pending: the price may recover before validTo
        return "price near the tolerance boundary"  # skip the +-2-wei knife edge

    @flow()
    def flow_switch_mode(self) -> None:
        # _setStonksAndOperatingMode sweeps an EXPIRED tracked order first (StaleOrderCleared, no
        # abandon), but ABANDONS a still-live one (OrderAbandoned). Branch on the order's expiry.
        # READING-FREE: predict the abandon-vs-sweep branch from the shadow order tracking + lp_mode.
        prev = self.stonks_treasury if not self.lp_mode else self.stonks_lp  # current (model-predicted)
        target = self.stonks_lp if not self.lp_mode else self.stonks_treasury
        prev_lp = self.lp_mode
        now = chain.blocks["latest"].timestamp + 1
        tracked = self.last_order
        tracked_valid_to = self.last_order_valid_to
        live_order = tracked != Address(0) and now <= tracked_valid_to
        tx = self.executor.setStonks(target.address, from_=self.admin)
        self.lp_mode = not self.lp_mode
        mode_set = [e for e in tx.events if isinstance(e, BuybackExecutor.StonksAndOperatingModeSet)]
        assert len(mode_set) == 1, "expected exactly one StonksAndOperatingModeSet event"
        assert mode_set[0].previousStonks == prev.address and mode_set[0].newStonks == target.address
        assert mode_set[0].previousLpModeEnabled == prev_lp and mode_set[0].newLpModeEnabled == self.lp_mode
        # _setStonksAndOperatingMode sweeps an EXPIRED order first (StaleOrderCleared, no abandon) but
        # ABANDONS a still-live one (OrderAbandoned). Receipt events verify the predicted branch.
        abandoned = [e for e in tx.events if isinstance(e, BuybackExecutor.OrderAbandoned)]
        if live_order:
            assert len(abandoned) == 1, "a live order must be abandoned on switch"
            assert abandoned[0].order == tracked and abandoned[0].validTo == tracked_valid_to, \
                f"OrderAbandoned ({abandoned[0].order},{abandoned[0].validTo}) != ({tracked},{tracked_valid_to})"
        else:
            assert len(abandoned) == 0, "no live order -> no OrderAbandoned event"
            # an EXPIRED tracked order is swept first: its residual stETH returns to its Stonks (prev,
            # the pre-switch active). A LIVE order is abandoned -- it keeps its stETH (orphaned).
            if tracked != Address(0):
                _resid = self.st.shares.get(tracked, 0) * self.st.total_pooled // self.st.total_shares
                if _resid >= 10:  # getSharesByPooledEth(balance) shares move to the Stonks; dust stays
                    _mv = _resid * self.st.total_shares // self.st.total_pooled
                    self.st.shares[prev.address] = self.st.shares.get(prev.address, 0) + _mv
                    self.st.shares[tracked] = self.st.shares.get(tracked, 0) - _mv
        # _setStonks finally recovers ALL loose stETH on the PREVIOUS Stonks to its AGENT (== treasury
        # here) when the balance >= MIN_ORDER_RESIDUAL_TO_RECOVER (10 wei) and the executor is still its
        # manager (always true in these flows). It runs in BOTH the abandon and the sweep branches and
        # includes any residual the sweep just returned to prev. Mirror the single-hop transfer by
        # moving getSharesByPooledEth(balance) shares prev -> treasury.
        _prev_bal = self.st.shares.get(prev.address, 0) * self.st.total_pooled // self.st.total_shares
        if _prev_bal >= 10:  # MIN_ORDER_RESIDUAL_TO_RECOVER
            _rec = _prev_bal * self.st.total_shares // self.st.total_pooled
            self.st.shares[prev.address] = self.st.shares.get(prev.address, 0) - _rec
            self.st.shares[self.treasury.address] = self.st.shares.get(self.treasury.address, 0) + _rec
        self.last_order = Address(0)  # any order is gone (abandoned or swept) after the switch
        self.last_order_valid_to = 0
        self.pending_order = None
        logger.info("flow_switch_mode: switched operating mode")

    @flow()
    def flow_seed_executor_ldo(self) -> None:
        # represents accumulated bought LDO sitting in the executor for LP pairing
        # full-wei resolution (not whole-token multiples) so sub-ONE rounding is exercised
        amt = random_int(ONE, 100_000 * ONE)
        mint_erc20(self.ldo, self.executor.address, amt)
        self.ldo_bal[self.executor.address] = self.ldo_bal.get(self.executor.address, 0) + amt
        logger.info("flow_seed_executor_ldo: seeded executor with LDO")

    @flow()
    def flow_add_liquidity(self) -> str | None:
        """Deposit into the pool when the executor's own canAddLiquidity() gate says a deposit would
        be Eligible, asserting structural success; otherwise assert the DETERMINISTIC revert (paused /
        NotInLpMode / ZeroLdo / ZeroStEth / oracle outage). Funding (LDO + stETH) is organic via the
        seed flows, and alignment to the pool EMA is organic via the biased price setters, so a
        successful deposit is reached occasionally over a long run rather than engineered here."""
        # READING-FREE: the DETERMINISTIC gates (pause / mode / zero-balance / oracle outage) are
        # predicted from the shadow. Beyond them the eligibility hinges on the Curve price_oracle() EMA
        # + deposit-value gate, which is NOT modeled -> drive the tx under may_revert and accept either
        # outcome (a successful deposit, reconciled by lp_balance in post_invariants, or one of the
        # EMA/value reverts). exec stETH balance derived inline from the shadow shares.
        if self.paused:
            with must_revert(Error("Pausable: paused")):
                self.executor.addLiquidity(from_=self.keeper)
            return "paused"
        if not self.lp_mode:
            with must_revert(BuybackExecutor.NotInLpMode):
                self.executor.addLiquidity(from_=self.keeper)
            return "not in LP mode"
        if self.ldo_bal.get(self.executor.address, 0) == 0:
            with must_revert(BuybackExecutor.ZeroLdoBalance):
                self.executor.addLiquidity(from_=self.keeper)
            return "zero LDO balance"
        exec_steth = self.st.shares.get(self.executor.address, 0) * self.st.total_pooled // self.st.total_shares
        if exec_steth == 0:
            with must_revert(BuybackExecutor.ZeroStEthBalance):
                self.executor.addLiquidity(from_=self.keeper)
            return "zero stETH balance"
        if not (self.feed_enabled[self.steth.address] and self.feed_enabled[self.ldo.address]):
            with must_revert(BuybackExecutor.OraclePriceUnavailable):
                self.executor.addLiquidity(from_=self.keeper)
            return "oracle feed disabled"
        # un-modeled EMA/deposit-value gate -> may succeed or revert; both are valid.
        with may_revert() as e:
            tx = self.executor.addLiquidity(from_=self.keeper)  # the one state-changing tx
        if e.value is not None:
            return "not eligible (EMA/value gate)"
        added = [ev for ev in tx.events if isinstance(ev, BuybackExecutor.LiquidityAdded)]
        assert len(added) == 1 and added[0].caller == self.keeper.address
        assert added[0].lpTokensMinted > 0, "eligible deposit minted no LP tokens"
        # maintain the shadow from the event amounts (receipt reads, allowed): the executor wraps
        # `wstEthAmount` stETH-shares to wstETH and deposits them (wstETH amount == stETH shares),
        # spends `ldoAmount` LDO, and gains `lpTokensMinted` LP tokens. Curve internals not modeled.
        self.st.shares[self.executor.address] = self.st.shares.get(self.executor.address, 0) - added[0].wstEthAmount
        self.ldo_bal[self.executor.address] = self.ldo_bal.get(self.executor.address, 0) - added[0].ldoAmount
        self.lp_balance += added[0].lpTokensMinted
        logger.info("flow_add_liquidity: deposited into the pool")

    @flow()
    def flow_remove_liquidity(self) -> str | None:
        # READING-FREE: LP balance from the shadow (resynced each flow). The exact proportional
        # withdrawal amounts need pool reads (balances/totalSupply) -> not modeled; use min floors of 1
        # and drive under may_revert (a tiny burn can proportionally round a leg to 0 and trip the pool
        # min-amount check). The event/return verify the burn; lp_balance reconciles in post_invariants.
        lp = self.lp_balance
        with must_revert(BuybackExecutor.ZeroLpAmount):
            self.executor.removeLiquidityAndRecoverToTreasury(0, 1, 1, from_=self.admin)
        with must_revert(BuybackExecutor.InsufficientLpTokenBalance):
            self.executor.removeLiquidityAndRecoverToTreasury(lp + 1, 1, 1, from_=self.admin)
        if lp == 0:
            return "no LP balance"
        burn = random_int(1, lp)
        with may_revert() as e:
            tx = self.executor.removeLiquidityAndRecoverToTreasury(burn, 1, 1, from_=self.admin)  # the one tx
        if e.value is not None:
            return "removal rounded a leg below the min floor"
        removed = [ev for ev in tx.events if isinstance(ev, BuybackExecutor.LiquidityRemoved)]
        assert len(removed) == 1, "expected exactly one LiquidityRemoved event"
        assert removed[0].caller == self.admin.address and removed[0].lpAmount == burn
        ldo_out, steth_out = tx.return_value
        # NOTE: the return value is (ldoAmount, stEthAmount) where stEthAmount is the wstETH UNWRAPPED
        # to stETH, but the LiquidityRemoved event carries the RAW pre-unwrap wstETH in its
        # `wstEthAmount` field (there is no `stEthAmount` field). The steth->shares model update below
        # uses `steth_out` (the actual stETH transferred).
        assert removed[0].ldoAmount == ldo_out and removed[0].wstEthAmount > 0 and steth_out > 0
        # maintain the shadow from the event: burn LP tokens; the withdrawn legs land on the treasury
        # (the LDO directly, the wstETH unwrapped to `stEthAmount` stETH -> treasury gains those shares).
        self.lp_balance -= burn
        self.st.shares[self.treasury.address] = self.st.shares.get(self.treasury.address, 0) + steth_out * self.st.total_shares // self.st.total_pooled
        self.ldo_bal[self.treasury.address] = self.ldo_bal.get(self.treasury.address, 0) + ldo_out
        logger.info("flow_remove_liquidity: removed liquidity and recovered to treasury")

    @flow()
    def flow_pause(self) -> None:
        if self.paused:
            self.executor.unpause(from_=self.admin)
            self.paused = False
        else:
            self.executor.pause(from_=self.admin)
            self.paused = True
        logger.info("flow_pause: toggled executor pause state")  # paused reconciled by invariant_wiring

    @flow()
    def flow_recover_erc20(self) -> None:
        # MANAGER_ROLE recovery of a throwaway stray token to treasury (one tx). The stray is ephemeral
        # and not shadow-tracked, so there's nothing to reconcile -- the recover's success exercises
        # the path; the LDO/wstETH recovery accounting is covered where those tokens are tracked.
        stray = MockERC20.deploy("Stray", "STR", from_=self.deployer)
        amt = random_int(ONE, 1000 * ONE)  # full-wei: exercise non-round amounts through recovery
        mint_erc20(stray, self.executor.address, amt)
        self.executor.recoverERC20(stray.address, amt, from_=self.admin)
        logger.info("flow_recover_erc20: recovered stray token to treasury")

    @flow()
    def flow_set_yearly_cap(self) -> None:
        # raise/lower the yearly cap, kept >= the SHADOW daily cap (cap setters don't checkpoint).
        new_yearly = self.daily_cap + random_int(0, 50_000_000 * ONE)
        self.allocator.setYearlyCapUSD(new_yearly, from_=self.admin)
        self.yearly_cap = new_yearly
        logger.info("flow_set_yearly_cap: set yearly cap")

    @flow()
    def flow_set_daily_cap(self) -> str | None:
        if self.min_spend > self.yearly_cap:
            return "cap range collapsed"
        # BIAS: occasionally set the daily cap to its floor (== minSpend) so a single allocate fills
        # the window and the next allocate reaches WindowCapReached.
        new_daily = self.min_spend if random_int(0, 9) == 0 else random_int(self.min_spend, self.yearly_cap)
        self.allocator.setDailyCapUSD(new_daily, from_=self.admin)
        self.daily_cap = new_daily
        logger.info("flow_set_daily_cap: set daily cap")

    @flow()
    def flow_set_min_spend(self) -> None:
        if random_int(0, 9) == 0:
            # BIAS: just above the balance-limited spendable -> drives AllocationBelowMin organically
            price = (self.price_steth // 10**10) * 10**10 if self.feed_enabled[self.steth.address] else 0
            bal_usd = (self.st.shares.get(self.allocator.address, 0) * self.st.total_pooled // self.st.total_shares) * price // ONE
            new_min = min(max(bal_usd + 1, 1), self.daily_cap)
        else:
            new_min = random_int(1, self.daily_cap)
        self.allocator.setMinSpendPerCallUSD(new_min, from_=self.admin)
        self.min_spend = new_min
        logger.info("flow_set_min_spend: set min spend per call")

    @flow()
    def flow_set_min_steth_price(self) -> None:
        price = (self.price_steth // 10**10) * 10**10 if self.feed_enabled[self.steth.address] else 0
        if random_int(0, 9) == 0 and price > 0:
            new_floor = price + ONE  # BIAS: above the live price -> drives StEthPriceBelowMin
        else:
            new_floor = random_int(1, 500) * ONE
        self.allocator.setMinStEthPriceUSD(new_floor, from_=self.admin)
        self.min_steth_price = new_floor
        logger.info("flow_set_min_steth_price: set min stETH price floor")

    @flow()
    def flow_set_allocator_budget_params(self) -> None:
        """setReserveDailyRateUSD and setSurplusShareBP each run _checkpoint() with the CURRENT
        (pre-change) params, then change the param. READING-FREE: model the checkpoint from the shadow
        params, then update the shadow param."""
        now = chain.blocks["latest"].timestamp + 1  # the setter checkpoints at latest+1
        reserve = 0
        if now >= self.reserve_anchor_ts:
            reserve = self.reserve_rate * ((now - self.reserve_anchor_ts) // DAY + 1)
        total_rev = sum(self.rev_cum[s.address] for s in self.sources)
        surplus = total_rev - self.last_total_revenue - reserve
        q = (abs(surplus) * self.surplus_share_bp) // MAX_BASIS_POINTS
        delta = q if surplus >= 0 else -q
        if random_bool():
            new_rate = random_int(0, 5000) * ONE
            self.allocator.setReserveDailyRateUSD(new_rate, from_=self.admin)
            self.reserve_rate = new_rate
        else:
            new_bp = random_int(1, MAX_BASIS_POINTS)
            self.allocator.setSurplusShareBP(new_bp, from_=self.admin)
            self.surplus_share_bp = new_bp
        # apply the modeled checkpoint to the shadow (the param change applies only afterwards)
        self.budget_usd += delta
        self.last_total_revenue = total_rev
        self.reserve_anchor_ts = (now // DAY) * DAY + DAY
        logger.info("flow_set_allocator_budget_params: set allocator budget params")

    @flow()
    def flow_manage_revenue_source(self) -> str | None:
        """add/removeRevenueSource each run _checkpoint() over the CURRENT source set, then adjust the
        baseline by the (un)registered source's current total. READING-FREE: a fresh source starts at
        zero revenue (no read needed); model the checkpoint from the shadow. One counted tx (the
        add/remove; the deploy is infra)."""
        removing = len(self.sources) > 2 and random_bool()
        adding = (not removing) and len(self.sources) < 6
        if not (removing or adding):
            return "no add or remove"
        if removing:
            s = self.sources[-1]
            new_cum = 0
        else:
            s = StakingRevenueSource.deploy(self.oracle.address, self.locator.address, from_=self.deployer)
            new_cum = 0  # a fresh source reports zero cumulative revenue
        now = chain.blocks["latest"].timestamp + 1  # the add/remove checkpoints at latest+1
        reserve = 0
        if now >= self.reserve_anchor_ts:
            reserve = self.reserve_rate * ((now - self.reserve_anchor_ts) // DAY + 1)
        total_rev = sum(self.rev_cum[src.address] for src in self.sources)
        surplus = total_rev - self.last_total_revenue - reserve
        q = (abs(surplus) * self.surplus_share_bp) // MAX_BASIS_POINTS
        delta = q if surplus >= 0 else -q

        if removing:
            self.allocator.removeRevenueSource(s.address, from_=self.admin)
            self.budget_usd += delta  # checkpoint, then baseline -= removed source's current total
            self.last_total_revenue = total_rev - self.rev_cum[s.address]
            self.sources.remove(s)
            del self.rev_cum[s.address]
            del self.pending_steth[s.address]
        else:
            self.allocator.addRevenueSource(s.address, from_=self.admin)
            self.budget_usd += delta  # checkpoint, then baseline += new source's current total
            self.last_total_revenue = total_rev + new_cum
            self.sources.append(s)
            self.rev_cum[s.address] = new_cum
            self.pending_steth[s.address] = 0
        self.reserve_anchor_ts = (now // DAY) * DAY + DAY
        logger.info("flow_manage_revenue_source: checkpointed and adjusted revenue source baseline")

    @flow()
    def flow_set_order_max(self) -> None:
        # move the order-amount CEILING above the SHADOW floor (one tx); reconciled by invariant
        new_max = self.exec_min_order + random_int(1, 5000 * ONE)
        self.executor.setMaxAllowedOrderAmount(new_max, from_=self.admin)
        self.exec_max_order = new_max
        logger.info("flow_set_order_max: raised max order amount")

    @flow()
    def flow_set_order_min(self) -> None:
        # move the order-amount FLOOR below the SHADOW ceiling (one tx)
        new_min = random_int(1, self.exec_max_order - 1)
        self.executor.setMinAllowedOrderAmount(new_min, from_=self.admin)
        self.exec_min_order = new_min
        logger.info("flow_set_order_min: set min order amount")

    @flow()
    def flow_set_deposit_max(self) -> None:
        new_max = self.exec_min_deposit + random_int(1, 2_000_000 * ONE)
        self.executor.setMaxDepositValueUsd(new_max, from_=self.admin)
        self.exec_max_deposit = new_max
        logger.info("flow_set_deposit_max: raised max deposit value")

    @flow()
    def flow_set_deposit_min(self) -> None:
        new_min = random_int(1, self.exec_max_deposit - 1)
        self.executor.setMinDepositValueUsd(new_min, from_=self.admin)
        self.exec_min_deposit = new_min
        logger.info("flow_set_deposit_min: set min deposit value")

    @flow()
    def flow_set_divergence_tol(self) -> None:
        tol = random_int(1, 1000)
        self.executor.setPoolPriceDivergenceToleranceBps(tol, from_=self.admin)
        self.exec_div_tol = tol
        logger.info("flow_set_divergence_tol: set pool price divergence tolerance")

    @flow()
    def flow_set_bootstrap_tvl(self) -> None:
        tvl = random_int(1, 1_000_000) * ONE
        self.executor.setPoolBootstrapMinTvlUsd(tvl, from_=self.admin)
        self.exec_bootstrap_tvl = tvl
        logger.info("flow_set_bootstrap_tvl: set pool bootstrap min TVL")

    @flow()
    def flow_pause_stonks(self) -> None:
        # Toggle creation-pause OR signatures-pause on the active Stonks by SHADOW state (one tx per
        # path). Both are sticky and tracked per-Stonks (creation_paused / stonks_sig_paused) so the
        # order flows predict the right revert; reconciled by invariant_executor_flags_sync.
        st = self.stonks_lp.address if self.lp_mode else self.stonks_treasury.address  # active Stonks (shadow)
        if random_bool():
            if self.creation_paused[st]:
                self.executor.unpauseStonksCreation(from_=self.admin)
                self.creation_paused[st] = False
            else:
                self.executor.pauseStonksCreation(from_=self.admin)
                self.creation_paused[st] = True
        else:
            order_live = self.pending_order is not None and \
                chain.blocks["latest"].timestamp < self.pending_order.valid_to
            if self.stonks_sig_paused[st]:
                self.executor.unpauseStonksSignatures(from_=self.admin)
                self.stonks_sig_paused[st] = False
            elif order_live:
                # don't pause signatures while a live order is tracked -- it would starve
                # flow_cow_settle. settle-on-signatures-paused is still reached when signatures are
                # paused first and a later placeOrder (which works while paused) creates the order.
                logger.info("flow_pause_stonks: kept signatures live (order in flight)")
                return
            else:
                self.executor.pauseStonksSignatures(from_=self.admin)
                self.stonks_sig_paused[st] = True
        logger.info("flow_pause_stonks: toggled Stonks creation or signatures pause state")

    @flow()
    def flow_diverge_pool(self) -> None:
        """Drive a pool swap (one counted tx: the exchange; the token approve is free setup, and
        mint_erc20 is a cheatcode) to perturb the pool so its EMA drifts from the oracle over time.
        No pool-state read/assertion here -- the resulting divergence is what flow_add_liquidity's
        PoolPriceDivergenceTooHigh gate exercises; the swap's success (no revert) is the signal. (A
        single bounded swap does not monotonically move `last_prices` on the real Twocrypto pool, so
        asserting a direction here is unsound -- it's a flaky seed-dependent check.)"""
        amt = random_int(1_000, 100_000) * ONE
        mint_erc20(self.ldo, self.deployer.address, amt)
        self.ldo.approve(self.pool.address, amt, from_=self.deployer)
        with may_revert():  # the external-attack flows can leave the pool extreme enough that even a
            self.poolx.exchange(0, 1, amt, 0, from_=self.deployer)  # bounded swap reverts ('unsafe value for y')
        logger.info("flow_diverge_pool: drove a pool swap to perturb spot")

    @flow()
    def flow_donate_ldo(self) -> None:
        """Donate LDO into a protocol contract from an UNTRACKED EOA (one tx: the transfer; the mint is
        a cheatcode). Tests the protocol's accounting when an unexpected token appears -- including the
        'wrong' cases (LDO in the allocator, in the INACTIVE Stonks). The shadow tracks the donation,
        so invariant_steth_model's ldo_bal reconciliation catches any divergence the donation causes."""
        target = (self.executor.address, self.allocator.address, self.stonks_treasury.address,
                  self.stonks_lp.address, self.treasury.address)[random_int(0, 4)]
        amt = random_int(ONE, 50_000 * ONE)
        mint_erc20(self.ldo, self.donor.address, amt)              # cheatcode (free)
        self.ldo.transfer(target, amt, from_=self.donor)           # the one tx
        self.ldo_bal[target] = self.ldo_bal.get(target, 0) + amt
        logger.info("flow_donate_ldo: donated LDO into a protocol contract")

    @flow()
    def flow_donate_steth(self) -> None:
        """Donate stETH into a protocol contract (one tx). Unexpected stETH must not corrupt the
        predictions every flow makes from the shadow -- allocate's spendable balance cap,
        onStEthAllocated's free-stETH, placeOrder's sizing. stETH is share-based, so this is a
        rate-preserving mint; the shadow is updated inline and reconciled vs chain."""
        target = (self.executor.address, self.allocator.address, self.stonks_treasury.address,
                  self.stonks_lp.address, self.treasury.address)[random_int(0, 4)]
        amt = random_int(ONE, 50_000 * ONE)
        self.steth.mint(target, amt, from_=self.deployer)          # the one tx
        _minted = amt * self.st.total_shares // self.st.total_pooled  # shares at the pre-mint rate
        self.st.total_pooled += amt
        self.st.total_shares += _minted
        self.st.shares[target] = self.st.shares.get(target, 0) + _minted
        logger.info("flow_donate_steth: donated stETH into a protocol contract")

    @flow()
    def flow_donate_wsteth(self) -> None:
        """Donate wstETH into a protocol contract that should NOT hold it -- allocator / either Stonks
        / treasury (the executor is excluded: it legitimately wraps/holds wstETH for LP, a flow not
        balance-tracked here). wstETH is a plain non-rebasing ERC20, so mint_erc20 sets the balance
        exactly; wsteth_bal tracks the donation and the invariant reconciles it bit-exact -- unexpected
        wstETH in these contracts must not corrupt anything."""
        target = (self.allocator.address, self.stonks_treasury.address,
                  self.stonks_lp.address, self.treasury.address)[random_int(0, 3)]
        amt = random_int(ONE, 10_000 * ONE)
        mint_erc20(self.wsteth, self.donor.address, amt)          # cheatcode (free)
        self.wsteth.transfer(target, amt, from_=self.donor)       # the one tx
        self.wsteth_bal[target] = self.wsteth_bal.get(target, 0) + amt
        logger.info("flow_donate_wsteth: donated wstETH into a protocol contract")

    @flow()
    def flow_pool_swap_ext(self) -> None:
        """External attacker swaps LDO->wstETH on the REAL pool (untracked actor + cheatcode LDO; the
        actor pulls REAL wstETH OUT, so the pool never gains unbacked wstETH -> reconciliation stays
        green). Aggressive amounts under may_revert to manipulate spot/EMA -- the resulting divergence
        exercises flow_add_liquidity's PoolPriceDivergenceTooHigh gate. Curve math is NOT modeled."""
        amt = random_int(ONE, 1_000_000 * ONE)
        mint_erc20(self.ldo, self.actor.address, amt)              # cheatcode (free)
        self.ldo.approve(self.pool.address, amt, from_=self.actor)  # free
        with may_revert():                                         # a drain-sized swap reverts; fine
            self.poolx.exchange(0, 1, amt, 0, from_=self.actor)    # the one tx
        logger.info("flow_pool_swap_ext: external LDO->wstETH swap")

    @flow()
    def flow_pool_add_liquidity_ext(self) -> None:
        """External actor adds ONE-SIDED LDO liquidity to the pool (only LDO -> no unbacked wstETH).
        Imbalanced deposits are allowed-but-penalized on Twocrypto and move the price; may_revert
        absorbs an over-imbalanced revert. Untracked actor LP -> no protocol shadow change."""
        ldo_amt = random_int(ONE, 500_000 * ONE)
        mint_erc20(self.ldo, self.actor.address, ldo_amt)         # cheatcode (free)
        self.ldo.approve(self.pool.address, ldo_amt, from_=self.actor)  # free
        with may_revert():
            self.pool.add_liquidity([ldo_amt, 0], 0, from_=self.actor)  # the one tx
        logger.info("flow_pool_add_liquidity_ext: external one-sided LDO deposit")

    @flow()
    def flow_pool_remove_liquidity_ext(self) -> str | None:
        """The deployer (seed LP holder) burns part of its LP, draining BOTH legs out of the pool --
        a liquidity-removal / pool-drain vector. Tracked in self.ext_lp (reconciled in
        invariant_lp_balance_view). The drain must not corrupt the protocol; if it shrinks the pool
        below the bootstrap TVL, flow_add_liquidity's gate handles it. Curve math not modeled."""
        if self.ext_lp == 0:
            return "no external LP to remove"
        burn = random_int(1, self.ext_lp)
        with may_revert() as e:
            self.pool.remove_liquidity(burn, [0, 0], from_=self.deployer)  # the one tx
        if e.value is None:
            self.ext_lp -= burn
        logger.info("flow_pool_remove_liquidity_ext: external LP removal / pool drain")

    @flow()
    def flow_bad_stonks_switch(self) -> None:
        """setStonksAndOperatingMode with a Stonks whose receiver is neither this executor nor the
        treasury must revert InvalidStonksReceiver."""
        bad = Stonks.deploy(
            Stonks.InitParams(
                admin=self.admin.address, agent=self.treasury.address, manager=self.executor.address,
                tokenFrom=self.steth.address, tokenTo=self.ldo.address,
                amountConverter=self.amount_converter.address, orderSample=self.order_sample.address,
                orderDurationInSeconds=ORDER_DURATION, marginInBasisPoints=100,
                priceToleranceInBasisPoints=200, maxImprovementInBasisPoints=2**256 - 1,
                allowPartialFill=True, receiver=self.keeper.address),  # bad receiver
            from_=self.deployer)
        with must_revert(BuybackExecutor.InvalidStonksReceiver):
            self.executor.setStonks(bad.address, from_=self.admin)
        # NOTE: InvalidStonksTokenPair is unreachable here — Stonks' own constructor rejects an
        # ldo->steth pair via the AmountConverter (TokenFromNotSupported), so a wrong-pair Stonks
        # can't be deployed against this converter.
        # manager != executor -> InvalidStonksManager
        bad_mgr = Stonks.deploy(
            Stonks.InitParams(
                admin=self.admin.address, agent=self.treasury.address, manager=self.keeper.address,
                tokenFrom=self.steth.address, tokenTo=self.ldo.address,
                amountConverter=self.amount_converter.address, orderSample=self.order_sample.address,
                orderDurationInSeconds=ORDER_DURATION, marginInBasisPoints=100,
                priceToleranceInBasisPoints=200, maxImprovementInBasisPoints=2**256 - 1,
                allowPartialFill=True, receiver=self.treasury.address),
            from_=self.deployer)
        with must_revert(BuybackExecutor.InvalidStonksManager):
            self.executor.setStonks(bad_mgr.address, from_=self.admin)
        logger.info("flow_bad_stonks_switch: rejected invalid stonks receiver and manager")

    @flow()
    def flow_recover_ether(self) -> None:
        # The executor has no receive(), so force a nonzero ETH balance in directly, then MANAGER
        # sweeps it to the immutable TREASURY. Assert the full amount lands and none is stranded —
        # a broken transfer or wrong recovered amount now fails instead of a no-revert-on-zero no-op.
        amt = random_int(1, 100) * ONE
        self.executor.balance = amt
        pre_treasury = self.treasury.balance
        self.executor.recoverEther(from_=self.admin)
        assert self.executor.balance == 0, "recoverEther left ether in the executor"
        assert self.treasury.balance == pre_treasury + amt, "treasury did not receive the swept ether"
        logger.info("flow_recover_ether: swept ether to treasury")

    @flow()
    def flow_setter_reverts(self) -> None:
        """Exercise every setter's validation revert with deliberately invalid inputs (must_revert
        rolls back, so no shadow change)."""
        # executor order-amount / deposit-value / tolerance / bootstrap bounds
        with must_revert(BuybackExecutor.InvalidOrderAmountLimits):
            self.executor.setMinAllowedOrderAmount(0, from_=self.admin)
        with must_revert(BuybackExecutor.InvalidOrderAmountLimits):
            self.executor.setMaxAllowedOrderAmount(self.exec_min_order, from_=self.admin)  # == floor -> invalid
        with must_revert(BuybackExecutor.InvalidDepositValueLimits):
            self.executor.setMinDepositValueUsd(0, from_=self.admin)
        with must_revert(BuybackExecutor.InvalidDepositValueLimits):
            self.executor.setMaxDepositValueUsd(self.exec_min_deposit, from_=self.admin)  # == floor -> invalid
        with must_revert(BuybackExecutor.InvalidPoolPriceDivergenceTolerance):
            self.executor.setPoolPriceDivergenceToleranceBps(0, from_=self.admin)
        with must_revert(BuybackExecutor.InvalidPoolPriceDivergenceTolerance):
            self.executor.setPoolPriceDivergenceToleranceBps(1001, from_=self.admin)
        with must_revert(BuybackExecutor.InvalidPoolBootstrapMinTvlUsd):
            self.executor.setPoolBootstrapMinTvlUsd(0, from_=self.admin)
        with must_revert(BuybackExecutor.InvalidPoolBootstrapMinTvlUsd):
            self.executor.setPoolBootstrapMinTvlUsd(1_000_001 * ONE, from_=self.admin)
        # allocator cap / share validations
        with must_revert(BuybackAllocator.YearlyCapUSDZero):
            self.allocator.setYearlyCapUSD(0, from_=self.admin)
        with must_revert(BuybackAllocator.DailyCapUSDZero):
            self.allocator.setDailyCapUSD(0, from_=self.admin)
        with must_revert(BuybackAllocator.DailyCapExceedsYearlyCap):
            self.allocator.setDailyCapUSD(self.yearly_cap + 1, from_=self.admin)
        with must_revert(BuybackAllocator.MinSpendPerCallUSDZero):
            self.allocator.setMinSpendPerCallUSD(0, from_=self.admin)
        with must_revert(BuybackAllocator.MinSpendPerCallExceedsDailyCap):
            self.allocator.setMinSpendPerCallUSD(self.daily_cap + 1, from_=self.admin)
        with must_revert(BuybackAllocator.SurplusShareBPInvalid):
            self.allocator.setSurplusShareBP(0, from_=self.admin)
        with must_revert(BuybackAllocator.SurplusShareBPInvalid):
            self.allocator.setSurplusShareBP(MAX_BASIS_POINTS + 1, from_=self.admin)

        # ---- unauthorized callers: every role-gated entrypoint reverts AccessControl from `stranger`
        # (a fresh account holding no roles). Covers DEFAULT_ADMIN_ROLE, MANAGER_ROLE, EMERGENCY_ROLE
        # across both contracts. OZ v4.9 reverts with the "... is missing role ..." string error.
        with must_revert(Error) as e:
            self.allocator.setDailyCapUSD(1, from_=self.stranger)          # allocator DEFAULT_ADMIN
        assert "missing role" in str(e.value)
        with must_revert(Error) as e:
            self.allocator.setExecutor(self.executor.address, from_=self.stranger)
        assert "missing role" in str(e.value)
        with must_revert(Error) as e:
            self.allocator.addRevenueSource(self.sources[0].address, from_=self.stranger)
        assert "missing role" in str(e.value)
        with must_revert(Error) as e:
            self.allocator.recoverERC20(self.ldo.address, 0, from_=self.stranger)  # MANAGER_ROLE
        assert "missing role" in str(e.value)
        with must_revert(Error) as e:
            self.executor.setMinAllowedOrderAmount(MIN_ORDER, from_=self.stranger)  # executor DEFAULT_ADMIN
        assert "missing role" in str(e.value)
        with must_revert(Error) as e:
            self.executor.setStonks(self.stonks_treasury.address, from_=self.stranger)
        assert "missing role" in str(e.value)
        with must_revert(Error) as e:
            self.executor.recoverERC20(self.ldo.address, 0, from_=self.stranger)  # MANAGER_ROLE
        assert "missing role" in str(e.value)
        with must_revert(Error) as e:
            self.executor.removeLiquidityAndRecoverToTreasury(1, 1, 1, from_=self.stranger)  # MANAGER_ROLE
        assert "missing role" in str(e.value)
        with must_revert(Error) as e:
            self.executor.pause(from_=self.stranger)                       # EMERGENCY_ROLE
        assert "missing role" in str(e.value)

        # ---- PER-ROLE isolation: caller holds every role EXCEPT the one under test; the revert must
        # still name the SPECIFIC required role (so a regression checking the wrong role is caught).
        da_hex = "0x" + self.da_role.hex()   # cached role constants (immutable post-deploy)
        mgr_hex = "0x" + self.mgr_role.hex()
        emg_hex = "0x" + self.emg_role.hex()
        # executor DEFAULT_ADMIN gate (caller has MGR+EMG, not DA)
        with must_revert(Error) as e:
            self.executor.setMinAllowedOrderAmount(MIN_ORDER, from_=self.exec_no_da)
        assert da_hex in str(e.value), f"expected missing {da_hex}: {str(e.value)}"
        # executor MANAGER gate (caller has DA+EMG, not MGR)
        with must_revert(Error) as e:
            self.executor.recoverERC20(self.ldo.address, 0, from_=self.exec_no_mgr)
        assert mgr_hex in str(e.value), f"expected missing {mgr_hex}: {str(e.value)}"
        # executor EMERGENCY gate (caller has DA+MGR, not EMG)
        with must_revert(Error) as e:
            self.executor.pause(from_=self.exec_no_emg)
        assert emg_hex in str(e.value), f"expected missing {emg_hex}: {str(e.value)}"
        # allocator DEFAULT_ADMIN gate (caller has MGR, not DA)
        with must_revert(Error) as e:
            self.allocator.setDailyCapUSD(1, from_=self.alloc_no_da)
        assert da_hex in str(e.value), f"expected missing {da_hex}: {str(e.value)}"
        # allocator MANAGER gate (caller has DA, not MGR)
        with must_revert(Error) as e:
            self.allocator.recoverERC20(self.ldo.address, 0, from_=self.alloc_no_mgr)
        assert mgr_hex in str(e.value), f"expected missing {mgr_hex}: {str(e.value)}"
        logger.info("flow_setter_reverts: exercised setter validation and role reverts")

    @flow()
    def flow_double_activate(self) -> None:
        # activate() is single-use -> AlreadyActivated on any later call
        with must_revert(BuybackAllocator.AlreadyActivated):
            self.allocator.activate(from_=self.admin)
        logger.info("flow_double_activate: asserted re-activation reverts AlreadyActivated")

    @flow()
    def flow_fund_stonks(self) -> None:
        # fund the active Stonks ABOVE the live min order so flow_place_order can actually size a real
        # order (the order-amount setters ratchet minAllowedOrderAmount high; a fixed small mint would
        # almost always leave the Stonks below the floor -> InsufficientStonksBalance). One tx.
        amt = self.exec_min_order + random_int(ONE, 50 * ONE)             # SHADOW min order
        st = self.stonks_lp.address if self.lp_mode else self.stonks_treasury.address  # active Stonks (shadow)
        self.steth.mint(st, amt, from_=self.deployer)
        # inline stETH mint (keeps global totals exact + the active Stonks' shares)
        _minted = amt * self.st.total_shares // self.st.total_pooled
        self.st.total_pooled += amt
        self.st.total_shares += _minted
        self.st.shares[st] = self.st.shares.get(st, 0) + _minted
        logger.info("flow_fund_stonks: minted stETH to the active Stonks")

    @flow()
    def flow_fund_executor_steth(self) -> None:
        # fund the executor with stETH (an LP leg, and free stETH the allocator hook can forward)
        amt = random_int(ONE, 1000 * ONE)
        self.steth.mint(self.executor.address, amt, from_=self.deployer)
        # inline stETH mint (keeps global totals exact)
        _minted = amt * self.st.total_shares // self.st.total_pooled
        self.st.total_pooled += amt
        self.st.total_shares += _minted
        self.st.shares[self.executor.address] = self.st.shares.get(self.executor.address, 0) + _minted
        logger.info("flow_fund_executor_steth: minted stETH to the executor")

    @flow()
    def flow_disable_feed(self) -> str | None:
        # sticky oracle outage on ONE token (one tx). The leaked disabled state is the thing under
        # test: flow_allocate predicts QuoteUnavailable, flow_add_liquidity OraclePriceUnavailable,
        # flow_cow_settle/place skip, and the oracle-reading invariants are shadow-guarded.
        # Keep outages OCCASIONAL (1-in-10): disabling a feed on every pick leaves both feeds down most
        # of the time and starves the order lifecycle of its price paths. The outage branches still hit
        # plenty over a long run.
        if random_int(0, 9) != 0:
            return "keep feeds on (outage is occasional)"
        tok = self.steth.address if random_bool() else self.ldo.address
        if not self.feed_enabled[tok]:
            return "already disabled"
        self.oracle.setTokenFeed(tok, IOracleRouter.QuoteDenomination.USD, 4_000_000_000, False, from_=self.admin)
        self.feed_enabled[tok] = False
        logger.info("flow_disable_feed: disabled a token oracle feed")

    @flow()
    def flow_enable_feed(self) -> str | None:
        # deterministically re-enable whichever feed is disabled (steth first) so outages clear
        # promptly instead of lingering and starving the order lifecycle of its price paths.
        if not self.feed_enabled[self.steth.address]:
            tok = self.steth.address
        elif not self.feed_enabled[self.ldo.address]:
            tok = self.ldo.address
        else:
            return "all feeds enabled"
        self.oracle.setTokenFeed(tok, IOracleRouter.QuoteDenomination.USD, 4_000_000_000, True, from_=self.admin)
        self.feed_enabled[tok] = True
        logger.info("flow_enable_feed: re-enabled a token oracle feed")

    # ============================ INVARIANTS ============================

    @invariant()
    def invariant_wiring(self) -> None:
        assert self.allocator.executor() == self.executor.address
        assert self.executor.hasRole(self.executor.ALLOCATOR_ROLE(), self.allocator.address)
        assert self.executor.lpModeEnabled() == self.lp_mode
        assert self.executor.paused() == self.paused

    @invariant()
    def invariant_budget_sync(self) -> None:
        assert self.allocator.budgetUSD() == self.budget_usd
        assert self.allocator.lastTotalRevenueUSD() == self.last_total_revenue
        assert self.allocator.reserveAnchorTS() == self.reserve_anchor_ts
        assert self.allocator.activationTS() == self.activation_ts  # set once, never changes

    @invariant()
    def invariant_allocator_config_sync(self) -> None:
        # the model-based allocator shadow (maintained reading-free by the converted flows) must match
        # the chain every pass -- this is what makes the prediction-only flows sound.
        assert self.allocator.surplusShareBP() == self.surplus_share_bp
        assert self.allocator.reserveDailyRateUSD() == self.reserve_rate
        assert self.allocator.dailyCapUSD() == self.daily_cap
        assert self.allocator.yearlyCapUSD() == self.yearly_cap
        assert self.allocator.minStEthPriceUSD() == self.min_steth_price
        assert self.allocator.minSpendPerCallUSD() == self.min_spend
        d = self.allocator.daily()
        y = self.allocator.yearly()
        assert d.endTS == self.daily_end and d.spentUSD == self.daily_spent, \
            f"daily window ({d.endTS},{d.spentUSD}) != shadow ({self.daily_end},{self.daily_spent})"
        assert y.endTS == self.yearly_end and y.spentUSD == self.yearly_spent, \
            f"yearly window ({y.endTS},{y.spentUSD}) != shadow ({self.yearly_end},{self.yearly_spent})"

    @invariant()
    def invariant_executor_config_sync(self) -> None:
        # model-based executor config + flags + prices, maintained reading-free by the converted
        # setter/flag/price flows -- reconciled here so those prediction-only flows are sound.
        assert self.executor.minAllowedOrderAmount() == self.exec_min_order
        assert self.executor.maxAllowedOrderAmount() == self.exec_max_order
        assert self.executor.minDepositValueUsd() == self.exec_min_deposit
        assert self.executor.maxDepositValueUsd() == self.exec_max_deposit
        assert self.executor.poolPriceDivergenceToleranceBps() == self.exec_div_tol
        assert self.executor.poolBootstrapMinTvlUsd() == self.exec_bootstrap_tvl
        for s in (self.stonks_treasury.address, self.stonks_lp.address):
            assert Stonks(s).isCreationPaused() == self.creation_paused[s], "creation-pause shadow drift"
            assert Stonks(s).areSignaturesPaused() == self.stonks_sig_paused[s], "sig-pause shadow drift"
        # prices: when a feed is enabled the oracle returns exactly the shadow (feed-truncated) price;
        # a disabled feed REVERTS, so guard on feed_enabled (never read getUsdPrices while disabled).
        if self.feed_enabled[self.steth.address]:
            assert self.oracle.getUsdPrices(self.steth.address, self.steth.address)[0] == self.price_steth
        if self.feed_enabled[self.ldo.address]:
            assert self.oracle.getUsdPrices(self.ldo.address, self.ldo.address)[0] == self.price_ldo

    @invariant()
    def invariant_steth_model(self) -> None:
        # The whole stETH model is reconciled vs chain here (the flows maintain it; this invariant
        # verifies it -- so a flow that mis-routes a transfer is caught, not hidden). Totals are exact
        # (every mint/rebase is fed); per-account shares are routed through the protocol's plumbing.
        assert self.st.total_shares == self.steth.getTotalShares(), "steth model totalShares drift"
        assert self.st.total_pooled == self.steth.getTotalPooledEther(), "steth model totalPooledEther drift"
        # The allocator is reconciled BIT-EXACT: only clean single-hop transfers (allocate->executor,
        # funding mints) touch it, each moving getSharesByPooledEth(amount) shares -- the same integer
        # math the model does. A mis-routed transfer here is caught to the wei, not hidden.
        for a in (self.allocator.address,):
            model_bal = self.st.shares.get(a, 0) * self.st.total_pooled // self.st.total_shares
            chain_bal = self.steth.balanceOf(a)
            assert model_bal == chain_bal, f"steth model balance for {a}: model {model_bal} != chain {chain_bal}"
        # The Stonks / live Order / treasury(AGENT) sit on the CoW order lifecycle (fund -> fill ->
        # expire -> sweep). Each hop is modeled, but the sweep recovers an Order's *balance* (a wei
        # amount) whose share round-trip differs from the model by up to ~1 wei, and that dust feeds
        # back into the Stonks, accumulating a few wei per order within a sequence (reset every
        # pre_sequence). Bit-reproducing MigratedStETH's multi-hop transfer rounding for those few wei
        # has no test value, so these three are reconciled within a dust band, not bit-exact. The band
        # is comfortably below any real mis-route (a misrouted spend is >= minAllowedOrderAmount).
        _dust = STETH_DUST + 256 * (self.st.total_pooled // self.st.total_shares)  # absorbs per-sequence lifecycle dust
        # the executor sits on multi-hop routing too (LP wrap residual + onStEthAllocated) -> dust band
        _band = [self.executor.address, self.stonks_treasury.address, self.stonks_lp.address, self.treasury.address]
        if self.last_order != Address(0):
            _band.append(self.last_order)
        for a in _band:
            model_bal = self.st.shares.get(a, 0) * self.st.total_pooled // self.st.total_shares
            assert abs(model_bal - self.steth.balanceOf(a)) <= _dust, \
                f"steth model balance for {a}: model {model_bal} vs chain {self.steth.balanceOf(a)} exceeds dust band"
        # LDO balances the flows track (executor/treasury from the lifecycle + all donation targets),
        # and the executor's LP-token count. A donation that the protocol mis-accounts diverges here.
        for a in (self.executor.address, self.treasury.address, self.allocator.address,
                  self.stonks_treasury.address, self.stonks_lp.address):
            assert self.ldo_bal.get(a, 0) == self.ldo.balanceOf(a), \
                f"ldo_bal for {a}: model {self.ldo_bal.get(a, 0)} != chain {self.ldo.balanceOf(a)}"
        # wstETH donated into contracts that should not hold it (executor excluded -- it wraps for LP).
        # Plain ERC20, bit-exact; a donation the protocol mis-accounts diverges here.
        for a in (self.allocator.address, self.stonks_treasury.address,
                  self.stonks_lp.address, self.treasury.address):
            assert self.wsteth_bal.get(a, 0) == self.wsteth.balanceOf(a), \
                f"wsteth_bal for {a}: model {self.wsteth_bal.get(a, 0)} != chain {self.wsteth.balanceOf(a)}"
        assert self.lp_balance == self.executor.getLpTokenBalance(), \
            f"lp_balance model {self.lp_balance} != chain {self.executor.getLpTokenBalance()}"
        # the executor's order tracking, maintained by place/settle/switch/allocate
        assert self.last_order == self.executor.lastOrderAddress(), \
            f"last_order model {self.last_order} != chain {self.executor.lastOrderAddress()}"
        assert self.last_order_valid_to == self.executor.lastOrderValidTo(), "last_order_valid_to drift"

    @invariant()
    def invariant_window_bounds(self) -> None:
        # NOTE: spentUSD CAN exceed the cap after an admin lowers the cap mid-window — the contract
        # never claws back, it only blocks further spend (unspent=saturatedSub(cap,spent)). So the
        # only robust window invariant is endTS monotonicity (windows roll forward, never back).
        d = self.allocator.daily()
        y = self.allocator.yearly()
        assert d.endTS >= self.max_daily_end
        assert y.endTS >= self.max_yearly_end

    @invariant()
    def invariant_config_ranges(self) -> None:
        assert self.allocator.dailyCapUSD() <= self.allocator.yearlyCapUSD()
        assert self.allocator.minSpendPerCallUSD() <= self.allocator.dailyCapUSD()
        assert 0 < self.allocator.surplusShareBP() <= MAX_BASIS_POINTS
        assert self.executor.minAllowedOrderAmount() < self.executor.maxAllowedOrderAmount()
        assert self.executor.minDepositValueUsd() < self.executor.maxDepositValueUsd()
        assert 0 < self.executor.poolPriceDivergenceToleranceBps() <= 1000
        tvl = self.executor.poolBootstrapMinTvlUsd()
        assert 0 < tvl <= 1_000_000 * ONE

    @invariant()
    def invariant_spendable_status(self) -> None:
        # Independently model allocator.spendable()'s STATUS from shadow + live VIEW reads and assert
        # equality every pass, so the skip statuses (NoAvailableBudget / QuoteUnavailable /
        # StEthPriceBelowMin / WindowCapReached / AllocationBelowMin) and Eligible are checked
        # continuously as the price/cap/revenue/feed flows organically reach them. This DUPLICATES
        # flow_allocate's model; the one difference is the timestamp: spendable() is a VIEW at `latest`,
        # whereas an allocate() tx runs at latest+1. Keep in sync with flow_allocate.
        now = chain.blocks["latest"].timestamp
        share_bp = self.allocator.surplusShareBP()
        reserve_rate = self.allocator.reserveDailyRateUSD()
        reserve = 0
        if now >= self.reserve_anchor_ts:
            reserve = reserve_rate * ((now - self.reserve_anchor_ts) // DAY + 1)
        total_rev = sum(self.rev_cum[s.address] for s in self.sources)
        surplus = total_rev - self.last_total_revenue - reserve
        q = (abs(surplus) * share_bp) // MAX_BASIS_POINTS  # Solidity truncates toward zero
        delta = q if surplus >= 0 else -q
        new_budget = self.budget_usd + delta
        AS = BuybackAllocator.AllocationStatus
        available = new_budget if new_budget > 0 else 0
        d = self.allocator.daily()
        y = self.allocator.yearly()
        daily_spent = d.spentUSD if now < d.endTS else 0
        yearly_spent = y.spentUSD if now < y.endTS else 0
        daily_cap = self.allocator.dailyCapUSD()
        yearly_cap = self.allocator.yearlyCapUSD()
        daily_unspent = daily_cap - daily_spent if daily_cap > daily_spent else 0
        yearly_unspent = yearly_cap - yearly_spent if yearly_cap > yearly_spent else 0
        price = (self.price_steth // 10**10) * 10**10 if self.feed_enabled[self.steth.address] else 0
        min_price = self.allocator.minStEthPriceUSD()
        min_spend = self.allocator.minSpendPerCallUSD()
        bal = self.steth.balanceOf(self.allocator.address)
        if available == 0:
            pred = AS.NoAvailableBudget
        elif price == 0:
            pred = AS.QuoteUnavailable
        elif price < min_price:
            pred = AS.StEthPriceBelowMin
        else:
            su = min(available, yearly_unspent, daily_unspent)
            if su == 0:
                pred = AS.WindowCapReached
            else:
                sstEth = min(su * ONE // price, bal)
                su2 = sstEth * price // ONE
                pred = AS.AllocationBelowMin if su2 < min_spend else AS.Eligible
        st, usd, steth = self.allocator.spendable()
        assert st == pred, f"spendable status {st} != model {pred}"
        if pred == AS.Eligible:
            assert usd > 0 and steth > 0, f"Eligible quoted zero: {usd},{steth}"
        else:
            assert usd == 0 and steth == 0, f"non-Eligible {st} quoted nonzero: {usd},{steth}"

    @invariant()
    def invariant_order_tracking(self) -> None:
        addr = self.executor.lastOrderAddress()
        if addr != Address(0):
            # a tracked order is a real Order; its tracked validTo must equal the Order's own validTo
            _, tf, tt, _, _, validTo, _receiver = Order(addr).getOrderDetails()
            assert self.executor.lastOrderValidTo() == validTo, \
                f"tracked validTo {self.executor.lastOrderValidTo()} != order {validTo}"
            # the order sells stETH for LDO (sanity that we tracked the right kind of order)
            assert tf == self.steth.address and tt == self.ldo.address

    @invariant()
    def invariant_lp_balance_view(self) -> None:
        assert self.executor.getLpTokenBalance() == IERC20(self.pool.address).balanceOf(self.executor.address)
        # the deployer's external seed LP, maintained by flow_pool_remove_liquidity_ext
        assert self.ext_lp == IERC20(self.pool.address).balanceOf(self.deployer.address), \
            f"ext_lp model {self.ext_lp} != chain {IERC20(self.pool.address).balanceOf(self.deployer.address)}"

    @invariant(period=5)
    def invariant_view_functions_allocator(self) -> None:
        st, usd, steth = self.allocator.spendable()
        # status<->amounts consistency: only an Eligible quote may be nonzero; every skip status
        # must quote (0, 0). A bug quoting a spend on a skip (or zero on Eligible) now fails.
        if st == BuybackAllocator.AllocationStatus.Eligible:
            assert usd > 0 and steth > 0, f"Eligible spendable quoted zero: usd={usd} steth={steth}"
        else:
            assert usd == 0 and steth == 0, f"non-Eligible spendable quoted nonzero: {st} usd={usd} steth={steth}"
        # spendable stETH never exceeds the allocator's balance
        assert steth <= self.steth.balanceOf(self.allocator.address)
        assert self.allocator.executor() == self.executor.address
        assert self.allocator.reserveAnchorTS() >= self.activation_ts
        assert self.allocator.daily().endTS > 0 and self.allocator.yearly().endTS > 0

    @invariant(period=5)
    def invariant_view_functions_executor(self) -> None:
        # canAddLiquidity is true only when a deposit would be Eligible, which requires LP mode.
        # In treasury mode it must be False — a bug returning true there now fails.
        if not self.executor.lpModeEnabled():
            assert self.executor.canAddLiquidity() is False, "canAddLiquidity true outside LP mode"
        # getAvailableLiquidity must exactly match the contract's _computeBalancedAmounts model:
        # (0,0) on a zero balance or unavailable oracle, otherwise the balanced pair (sized by the
        # smaller-USD leg). Replicating it inline catches any one-sided/incorrect quote.
        ldo_amt, steth_amt = self.executor.getAvailableLiquidity()  # executor catches a down oracle -> (0,0)
        ldo_bal = self.ldo.balanceOf(self.executor.address)
        steth_bal = self.steth.balanceOf(self.executor.address)
        # SHADOW-GUARD: a disabled feed makes oracle.getUsdPrices REVERT (not return 0), which would
        # abort the campaign here (invariants can't use may_revert). flow_disable_feed leaves a feed
        # sticky-off, so derive prices_valid from the shadow and only read the oracle when both are on.
        if self.feed_enabled[self.ldo.address] and self.feed_enabled[self.steth.address]:
            ldo_usd, steth_usd = self.oracle.getUsdPrices(self.ldo.address, self.steth.address)
            prices_valid = ldo_usd != 0 and steth_usd != 0
        else:
            ldo_usd, steth_usd, prices_valid = 0, 0, False
        if ldo_bal == 0 or steth_bal == 0 or not prices_valid:
            assert ldo_amt == 0 and steth_amt == 0, f"expected (0,0), got ({ldo_amt},{steth_amt})"
        else:
            ldo_usd_value = ldo_bal * ldo_usd // ONE
            steth_usd_value = steth_bal * steth_usd // ONE
            if ldo_usd_value <= steth_usd_value:
                exp_ldo, exp_steth = ldo_bal, ldo_bal * ldo_usd // steth_usd
            else:
                exp_steth, exp_ldo = steth_bal, steth_bal * steth_usd // ldo_usd
            assert ldo_amt == exp_ldo and steth_amt == exp_steth, \
                f"getAvailableLiquidity ({ldo_amt},{steth_amt}) != model ({exp_ldo},{exp_steth})"
        ps = self.executor.getPlacementStatus()
        assert ps.sellAmount <= self.executor.maxAllowedOrderAmount()
        if ps.canPlace:
            assert ps.activeOrder == Address(0) and not self.paused
        # getLpTokenBalance is exactly the executor's Curve LP-token balance (not a tautology)
        assert self.executor.getLpTokenBalance() == IERC20(self.pool.address).balanceOf(self.executor.address)


@chain.connect(accounts=20)
def test_buybacks_v2():
    BuybacksV2Test().run(sequences_count=50, flows_count=6000)
