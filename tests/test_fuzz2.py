import dataclasses
import logging
import os
from typing import Literal

from wake.testing import *
from wake.testing.fuzzing import *

from pytypes.stonks.contracts.automatedbuybacks.BuybackAllocator import BuybackAllocator
from pytypes.stonks.contracts.automatedbuybacks.BuybackExecutor import BuybackExecutor
from pytypes.stonks.contracts.automatedbuybacks.revenue.StakingRevenueSource import StakingRevenueSource
from pytypes.stonks.contracts.routers.OracleRouter import OracleRouter
from pytypes.stonks.contracts.interfaces.IFeedRegistry import IFeedRegistry
from pytypes.stonks.contracts.interfaces.IOracleRouter import IOracleRouter
from pytypes.stonks.contracts.interfaces.IWstETH import IWstETH
from pytypes.stonks.contracts.interfaces.IStakingRouter import IStakingRouter
from pytypes.stonks.contracts.interfaces.ILidoLocator import ILidoLocator
from pytypes.stonks.contracts.factories.StonksFactory import StonksFactory
from pytypes.stonks.contracts.factories.AmountConverterFactory import AmountConverterFactory
from pytypes.stonks.contracts.interfaces.IStonks import IStonks
from pytypes.stonks.contracts.interfaces.ICoWSwapSettlement import ICoWSwapSettlement
from pytypes.stonks.contracts.stubs.ChainlinkFeedRegistryStub import ChainlinkFeedRegistryStub
from pytypes.stonks.contracts.Order import Order
# Core (0.6.12) stETH interface exposes the share-conversion views (getSharesByPooledEth) the
# minimal stonks IStETH lacks; needed for exact, rounding-faithful stETH balance accounting.
from pytypes.core.contracts._0_6_12.interfaces.IStETH import IStETH
# Full Lido interface exposes transferShares — the only way to move the executor's stETH to an EXACT
# zero balance (a plain amount-based transfer leaves 1 wei behind due to share rounding); used by
# flow_add_liquidity_zero_steth to reach the ZeroStEthBalance precondition revert.
from pytypes.core.contracts.common.interfaces.ILido import ILido
from pytypes.tests.PocInterfaces import (
    ICurveTwocryptoFactory,
    ICurveTwocrypto,
)
from pytypes.tests.IERC20Metadata import IERC20Metadata
from pytypes.stonks.node_modules.openzeppelin.contracts.security.Pausable import Pausable
# TokenRateNotifier (in-scope, core repo) is the live wiring between Lido rebases and
# StakingRevenueSource.pushTokenRate. A controllable LidoLocatorStub lets the dedicated notifier
# source accept the notifier as its authorized rebase caller while resolving lido()/stakingRouter()
# to the REAL mainnet contracts. The observer stubs exercise the no-args/with-args separation and
# the notifier's failure handling.
from pytypes.core.contracts._0_8_9.TokenRateNotifier import TokenRateNotifier
from pytypes.stonks.contracts.test.StakingRevenueSourceStubs import LidoLocatorStub, StakingRouterStub
from pytypes.tests.TokenRateObserverStubs import (
    NoArgsObserverStub,
    RevertingObserverStub,
)
# AssetRecovererACL defines the shared admin/treasury constructor guards (InvalidAdminAddress /
# InvalidTreasuryAddress) reused by both NEST contracts; referenced by flow_constructor_validation.
from pytypes.stonks.contracts.automatedbuybacks.AssetRecovererACL import AssetRecovererACL
# Minimal doubles to reach the two BuybackExecutor constructor guards the real mainnet wstETH /
# Curve pool can never trigger (InvalidCurvePoolPriceOracle, InvalidStEthAddress).
from pytypes.tests.ConstructorRevertStubs import CurvePoolStub, WstEthZeroStEthStub
# Minimal IRevenueSource double (ERC-165 + zero cumulative) used to fill the allocator's
# MAX_REVENUE_SOURCES set in the constructor RevenueSourceLimitReached case.
from pytypes.stonks.contracts.test.BuybackAllocatorStubs import RevenueSourceStub

ST_ETH = IERC20Metadata("0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84")
WST_ETH = IERC20Metadata("0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0")
LDO = IERC20Metadata("0x5A98FcBEA516Cf06857215779Fd812CA3beF1B32")
FEED_REGISTRY = IFeedRegistry("0x47Fb2585D2C56Fe188D0E6ec628a38b74fCeeeDf")
LIDO_LOCATOR = Account("0xC1d0b3DE6792Bf6b4b37EccdcC24e45978Cfd2Eb")
CURVE_TWOCRYPTO_FACTORY = ICurveTwocryptoFactory("0x98EE851a00abeE0d95D08cF4Ca2BdCE32aeaAF7F")

# CoW Protocol + Lido DAO addresses used to wire the Stonks trade stack on the fork.
AGENT = Account("0x3e40D73EB977Dc6a537aF587D48316feE66E9C8c")
COW_SETTLEMENT = Account("0x9008D19f58AAbD9eD0D60971565AA8510560ab41")
COW_VAULT_RELAYER = Account("0xC92E8bdf79f0507f65a392b0ab4667716BFE0110")
# stETH is share-based and cannot be minted to an account via storage pokes (it would desync the
# total); the wstETH contract holds millions of stETH on mainnet, so it serves as the stETH funding
# whale (impersonated on the fork). A global RATE change (rebase) is different and IS pokeable — see
# flow_steth_rebase / STETH_TOTAL_SHARES_SLOT.
STETH_WHALE = Account("0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0")
# This Lido packs total + external shares into one slot: low128 = total shares, high128 = external
# shares (keccak256("lido.StETH.totalAndExternalShares")). Scaling the total-shares half with pooled
# ether held fixed scales pooledEth-per-share, a faithful & reliable on-fork rebase (flow_steth_rebase).
# The legacy "lido.StETH.totalShares" / "lido.Lido.beaconBalance" slots are UNUSED in this version.
STETH_TOTAL_SHARES_SLOT = int.from_bytes(keccak256(b"lido.StETH.totalAndExternalShares"), "big")
MASK128 = (1 << 128) - 1

# Stonks trade parameters (within the contract's documented bps/duration limits).
STONKS_ORDER_DURATION = 3600
STONKS_MARGIN_BPS = 100
STONKS_PRICE_TOLERANCE_BPS = 200
STONKS_MAX_IMPROVEMENT_BPS = 0
# Default allowPartialFill for the main/non-partial Stonks: False, so their Orders bake
# partiallyFillable == false. (The isolated price subsystem also deploys allowPartialFill=True
# variants for flow_order_partial_fill, which pass partially_fillable=True explicitly.)
STONKS_ALLOW_PARTIAL_FILL = False

# GPv2Order EIP-712 constants (copied verbatim from contracts/lib/GPv2Order.sol) for reconstructing
# the full order struct hash off-chain and verifying the Order's baked constants exactly.
GPV2_TYPE_HASH = bytes.fromhex("d5a25ba2e97094ad7d83dc28a6572da797d6b3e7fc6663bd93efb789fc17e489")
GPV2_KIND_SELL = bytes.fromhex("f3b277728b3fee749481eb3e0b3b48980dbbab78658fc419025cb16eee346775")
GPV2_BALANCE_ERC20 = bytes.fromhex("5a28e9363bb942b639270062aa6bb295f434bcdfc42c97267bf003f272060dc9")

# --- Isolated Order price-validation subsystem (controllable Chainlink stub) ---
# Chainlink Feed Registry's USD denomination marker address.
USD_DENOMINATION = Address("0x0000000000000000000000000000000000000348")
# A fixed, non-zero dummy aggregator for the stub feeds (kept constant across price moves so the
# OracleRouter's feed-config sync check never trips; only the answer changes).
ISO_FEED_AGGREGATOR = Address("0x0000000000000000000000000000000000001234")
ISO_FEED_DECIMALS = 8
ISO_MARGIN_BPS = 100          # 1% Stonks margin for the isolated trade stack
ISO_ORDER_DURATION = 86400    # max allowed; keeps each order live for the place->validate window
ISO_SELL_AMOUNT = 10**16      # 0.01 wstETH sold per probe order
MAX_UINT256 = 2**256 - 1
MAX_UINT32 = 2**32 - 1        # Order/Stonks validTo is uint32 (CoW GPv2Order.validTo limit)
ERC1271_AMOUNT_EQUALITY_TOLERANCE = 2  # Order.AMOUNT_EQUALITY_TOLERANCE
# Initial stETH funding for the allocator so the allocate() release path is actually reachable.
ALLOCATOR_FUNDING_STETH = 100_000 * 10**18
# Smallest residual stETH on an expired order worth recovering (BuybackExecutor constant).
MIN_ORDER_RESIDUAL_TO_RECOVER = 10

E18 = 10**18
ONE_DAY = 24 * 3600
ONE_YEAR = 365 * ONE_DAY
MAX_BASIS_POINTS = 10_000

# Oracle feed staleness window. Set far above the bounded cumulative time-warp budget (below) so the
# real mainnet Chainlink feeds (whose updatedAt is frozen at fork time) never read as stale during a
# sequence — keeping the economic happy paths (Eligible allocate, convert, placeOrder, addLiquidity)
# reachable the whole run instead of being permanently disabled after the first large jump (staleness
# pausing buybacks is intended behavior).
# Fits uint32 (maxStalenessSeconds): 25y ~= 7.9e8 < 2**32.
STALENESS = 25 * ONE_YEAR
# Per-call cap on a time-warp: large enough to exercise multi-day reserve accrual and daily/yearly
# window rolls, small enough that the reserve charge stays recoverable by revenue.
WARP_MAX_STEP = 30 * ONE_DAY
# Cumulative time-warp budget per sequence. Kept well under STALENESS (so feeds stay fresh) AND under
# 2**32 - fork_timestamp (so the uint32 validTo ceiling, ~year 2106, is never crossed).
MAX_TOTAL_WARP = 20 * ONE_YEAR

# Max number of revenue sources the allocator accepts (BuybackAllocator.MAX_REVENUE_SOURCES).
MAX_REVENUE_SOURCES = 50
# Max observers across both kinds the notifier accepts (TokenRateNotifier.MAX_OBSERVERS_COUNT).
MAX_OBSERVERS_COUNT = 32
# Executor bounds (BuybackExecutor constants).
MAX_POOL_DIVERGENCE_TOLERANCE_BPS = 1000
MAX_POOL_BOOTSTRAP_MIN_TVL_USD = 1_000_000 * E18
# Smallest *valid* divergence tolerance the setter flow assigns. The setter accepts any value in
# (0, 1000], but a balanced pool deposited at the oracle ratio diverges by ~1 bp, so keeping the
# accepted tolerance well above that guarantees addLiquidity's Eligible-vs-divergence prediction is
# never at the rounding boundary. Invalid values (0 and >1000) are still fuzzed for the revert path.
MIN_VALID_DIVERGENCE_TOLERANCE_BPS = 50
# Fixed candidate ceilings for the executor's uint128 order/deposit setters. Far above the
# realistic configured values yet well below 2**128, so fuzzed values never overflow the ABI type
# and the min<max validity transitions are still reachable.
ORDER_AMOUNT_CEIL = 10**24
DEPOSIT_VALUE_CEIL = 10**28
# Ceiling for the allocator's uint128 USD cap setters; bounds the daily<=yearly mutual ratchet.
CAP_VALUE_CEIL = 10**28

# ERC-1271 magic value returned by Order.isValidSignature for an acceptable order.
ERC1271_MAGIC_VALUE = bytes4(bytes.fromhex("1626ba7e"))

logger = logging.getLogger(__name__)

# Initial BuybackExecutor / BuybackAllocator constructor parameters. Both constructors validate
# every configurable parameter against the documented ranges (see math.md and the NatSpec).

# Executor params
POOL_PRICE_DIVERGENCE_TOLERANCE_BPS = 100  # 1%, within (0, 1000]
MIN_ALLOWED_ORDER_AMOUNT = 10**16          # 0.01 stETH
MAX_ALLOWED_ORDER_AMOUNT = 100 * E18       # 100 stETH
MIN_DEPOSIT_VALUE_USD = 100 * E18          # $100 (1e18-scaled)
MAX_DEPOSIT_VALUE_USD = 1_000_000 * E18    # $1,000,000 (1e18-scaled)
POOL_BOOTSTRAP_MIN_TVL_USD = 100_000 * E18  # $100,000, within (0, 1_000_000e18]

# Allocator params
DAILY_CAP_USD = 50_000 * E18               # $50,000/day
YEARLY_CAP_USD = 10_000_000 * E18          # $10,000,000/year (>= dailyCap)
RESERVE_DAILY_RATE_USD = 10_000 * E18      # $10,000/day reserved for the DAO
MIN_STETH_PRICE_USD = 1_000 * E18          # $1,000 stETH price floor
MIN_SPEND_PER_CALL_USD = 100 * E18         # $100, must be <= dailyCap
SURPLUS_SHARE_BP = 5000                    # 50%, within (0, 10000]

# Curve Twocrypto-NG factory params copied from a live mainnet pool (valid factory inputs).
CURVE_A = 400000
CURVE_GAMMA = 145000000000000
CURVE_MID_FEE = 26000000
CURVE_OUT_FEE = 45000000
CURVE_FEE_GAMMA = 230000000000000
CURVE_ALLOWED_EXTRA_PROFIT = 2000000000000
CURVE_ADJUSTMENT_STEP = 146000000000000
CURVE_MA_EXP_TIME = 866

# OracleRouter errors that surface when a Chainlink feed read fails (e.g. after a long time warp
# pushes the feed past its staleness window). convertPendingRevenueToUSD reads the oracle directly,
# so these bubble up unchanged.
_ORACLE_READ_ERRORS = (
    OracleRouter.OracleStale,
    OracleRouter.OracleBadAnswer,
    OracleRouter.OracleUnanswered,
    OracleRouter.OracleQuantizedToZero,
    StakingRevenueSource.OracleReturnedZeroPrice,
)


def _trunc_div(a: int, b: int) -> int:
    """Solidity-style integer division: truncates toward zero (Python // floors)."""
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


class NestFuzzTest(FuzzTest):
    admin: Account
    treasury: Account
    allocator: BuybackAllocator
    executor: BuybackExecutor
    # A second fully-functional executor (treasury mode) used only by flow_set_executor_routing inside
    # a reverted snapshot, to verify allocate() routes onStEthAllocated to a newly-set executor.
    alt_executor: BuybackExecutor
    alt_stonks: Account
    oracle_router: OracleRouter
    curve_pool: ICurveTwocrypto
    wsteth: IWstETH
    lp_token: IERC20Metadata
    # Independent mirror of the Curve pool's internal LDO reserve (balances(0)): the executor is the
    # pool's sole LP, so this equals cumulative LDO deposited minus LDO withdrawn (exact, fee-free on
    # balanced moves). Cross-checked against the live pool in invariant_curve_pool.
    pool_ldo_reserve: int
    rebase_receiver: Account
    staking_router: IStakingRouter
    lido: IStETH
    price_unit: int
    # Fork base timestamp captured at sequence start; the time-warp cap is measured from it.
    fork_timestamp: int
    treasury_stonks: Account
    lp_stonks: Account
    # StonksFactory + its AmountConverter / Order sample, kept for the deployStonks fuzz flow.
    stonks_factory: StonksFactory
    amount_converter: Address
    stonks_order_sample: Address
    # Purpose-built Stonks that each fail one setStonks validation check.
    bad_stonks_receiver: Account
    bad_stonks_pair: Account
    bad_stonks_manager: Account

    # Role identifiers (read once at setup) and the executor pause mirror.
    manager_role: bytes
    emergency_role: bytes
    allocator_role: bytes
    default_admin_role: bytes
    alloc_eoa: Account
    exec_paused: bool
    treasury_eth: int

    # Registered revenue-source set mirror, and every source ever deployed (for per-source state).
    revenue_sources: List[StakingRevenueSource]
    all_sources: List[StakingRevenueSource]
    pending_steth: dict
    last_report_ts: dict
    cumulative_usd: dict

    # Allocator config mirror.
    daily_cap: int
    yearly_cap: int
    reserve_daily_rate: int
    min_steth_price: int
    min_spend_per_call: int
    surplus_share_bp: int
    alloc_executor: Address

    # Allocator accounting mirror.
    budget_usd: int
    last_total_revenue_usd: int
    activation_ts: int
    reserve_anchor_ts: int
    daily_end_ts: int
    daily_spent: int
    yearly_end_ts: int
    yearly_spent: int

    # Executor config mirror.
    exec_div_tol: int
    exec_min_order: int
    exec_max_order: int
    exec_min_deposit: int
    exec_max_deposit: int
    exec_bootstrap_tvl: int
    exec_lp_mode: bool
    exec_stonks: Address
    exec_order_duration: int
    last_order: Address
    last_order_valid_to: int
    # GPv2Order reconstruction inputs (read once at setup; constant for all orders).
    cow_domain_separator: bytes
    gpv2_app_data: bytes

    # Isolated Order price-validation subsystem (controllable Chainlink stub -> dedicated
    # OracleRouter/AmountConverter/Stonks), used to exercise the improvement/shortfall branches the
    # static main fork can never reach.
    iso_registry: ChainlinkFeedRegistryStub
    iso_router: OracleRouter
    iso_converter: Address
    iso_stonks_strict: Account
    iso_stonks_capped: Account
    iso_stonks_uncapped: Account
    # Deployed with receiver == address(0): the Stonks constructor must resolve it to AGENT.
    iso_stonks_default_receiver: Account
    # Partial-fill (allowPartialFill=True) variants: (stonks, priceToleranceBps, maxImprovementBps).
    iso_partial_variants: list
    order_funder: Account

    # TokenRateNotifier wiring (the rebase -> pushTokenRate bridge) and its observers.
    notifier: TokenRateNotifier
    notifier_source: StakingRevenueSource
    notifier_locator: LidoLocatorStub
    noargs_observer: NoArgsObserverStub
    reverting_observer: RevertingObserverStub
    rate_provider: Account
    noargs_push_count: int
    notifier_observer_count: int
    # 0/0-fee StakingRouter stub for covering pushTokenRate's totalFee==0 branch.
    zero_fee_router: StakingRouterStub

    # Constructor-revert doubles: a pool whose coins match (LDO, wstETH) but whose
    # price_oracle() is zero (-> InvalidCurvePoolPriceOracle), a zero-stETH wstETH double, and a pool
    # whose coin1 points at that double (-> InvalidStEthAddress, reached only after the coins check).
    ctor_pool_price_zero: CurvePoolStub
    ctor_wsteth_zero_steth: WstEthZeroStEthStub
    ctor_pool_for_steth: CurvePoolStub
    # MAX_REVENUE_SOURCES minimal IRevenueSource doubles, to fill the allocator set to the cap in the
    # constructor RevenueSourceLimitReached case.
    ctor_limit_sources: List[RevenueSourceStub]

    # Token balance mirror. stETH is tracked as SHARES (exact, rebase-faithful); other tokens by amount.
    steth_shares: dict
    order_shares: dict
    # Order address -> its GPv2 orderHash (captured from OrderCreated), for isValidSignature checks.
    order_hashes: dict
    balances: dict

    # ------------------------------------------------------------------ setup

    def pre_sequence(self) -> None:
        # Fork base time (each sequence starts here: wake reverts to a pre-sequence snapshot). The
        # time-warp cap (MAX_TOTAL_WARP) is measured from this, keeping the oracle within STALENESS.
        self.fork_timestamp = chain.blocks["latest"].timestamp
        self.admin = Account.new()
        self.treasury = Account.new()
        # Generous gas budget: the admin signs many setup + governance txs (including the notifier
        # observer-cap burst that deploys ~30 stubs in one snapshotted flow).
        self.admin.balance = 1_000_000 * E18

        self.staking_router = IStakingRouter(
            ILidoLocator(LIDO_LOCATOR.address).stakingRouter()
        )
        self.lido = IStETH(ILidoLocator(LIDO_LOCATOR.address).lido())

        self.oracle_router = OracleRouter.deploy(self.admin, FEED_REGISTRY.address)
        self._configure_oracle_feeds()
        self.price_unit = self.oracle_router.PRICE_UNIT()

        self.curve_pool = self._deploy_curve_pool()
        self.wsteth = IWstETH(WST_ETH.address)
        self.lp_token = IERC20Metadata(self.curve_pool.address)

        source0 = StakingRevenueSource.deploy(self.oracle_router, LIDO_LOCATOR)
        self.revenue_sources = [source0]
        self.all_sources = [source0]
        self.pending_steth = {source0.address: 0}
        self.last_report_ts = {source0.address: 0}
        self.cumulative_usd = {source0.address: 0}

        self.executor = BuybackExecutor.deploy(
            BuybackExecutor.InitParams(
                admin=self.admin.address,
                treasury=self.treasury.address,
                wstEth=WST_ETH.address,
                ldo=LDO.address,
                oracleRouter=self.oracle_router.address,
                curvePoolAndToken=self.curve_pool.address,
                poolPriceDivergenceToleranceBps=POOL_PRICE_DIVERGENCE_TOLERANCE_BPS,
                minAllowedOrderAmount=MIN_ALLOWED_ORDER_AMOUNT,
                maxAllowedOrderAmount=MAX_ALLOWED_ORDER_AMOUNT,
                minDepositValueUsd=MIN_DEPOSIT_VALUE_USD,
                maxDepositValueUsd=MAX_DEPOSIT_VALUE_USD,
                poolBootstrapMinTvlUsd=POOL_BOOTSTRAP_MIN_TVL_USD,
            )
        )

        self.allocator = BuybackAllocator.deploy(
            BuybackAllocator.ConstructorParams(
                admin=self.admin.address,
                treasury=self.treasury.address,
                stEth=ST_ETH.address,
                oracleRouter=self.oracle_router.address,
                executor=self.executor.address,
                dailyCapUSD=DAILY_CAP_USD,
                yearlyCapUSD=YEARLY_CAP_USD,
                reserveDailyRateUSD=RESERVE_DAILY_RATE_USD,
                minStEthPriceUSD=MIN_STETH_PRICE_USD,
                minSpendPerCallUSD=MIN_SPEND_PER_CALL_USD,
                surplusShareBP=SURPLUS_SHARE_BP,
                revenueSources=[source0.address],
            )
        )

        # Authorized rebase callback caller (resolved live from the locator, impersonated).
        self.rebase_receiver = Account(
            ILidoLocator(LIDO_LOCATOR.address).postTokenRebaseReceiver()
        )
        self.rebase_receiver.balance = 10 * E18

        # Pre-activation: every `whenActivated`-gated entrypoint must revert NotActivated. Activation
        # is one-shot, so this can only be asserted here, before activate() runs.
        for call in (
            lambda: self.allocator.allocate(from_=self.admin),
            lambda: self.allocator.setSurplusShareBP(SURPLUS_SHARE_BP, from_=self.admin),
            lambda: self.allocator.setReserveDailyRateUSD(RESERVE_DAILY_RATE_USD, from_=self.admin),
            lambda: self.allocator.addRevenueSource(source0.address, from_=self.admin),
            lambda: self.allocator.removeRevenueSource(source0.address, from_=self.admin),
            lambda: self.allocator.spendable(),
        ):
            with may_revert() as ex_act:
                call()
            assert ex_act.value == BuybackAllocator.NotActivated()

        # One-time activation: records the revenue baseline and starts the reserve / spend windows.
        activate_tx = self.allocator.activate(from_=self.admin)
        now = activate_tx.block.timestamp

        # Config mirror.
        self.daily_cap = DAILY_CAP_USD
        self.yearly_cap = YEARLY_CAP_USD
        self.reserve_daily_rate = RESERVE_DAILY_RATE_USD
        self.min_steth_price = MIN_STETH_PRICE_USD
        self.min_spend_per_call = MIN_SPEND_PER_CALL_USD
        self.surplus_share_bp = SURPLUS_SHARE_BP
        self.alloc_executor = self.executor.address

        # Accounting mirror (see activate(): activationTS = today-midnight UTC, baseline = 0,
        # reserve anchored to the activation day, windows aligned to the activation day).
        self.activation_ts = (now // ONE_DAY) * ONE_DAY
        self.last_total_revenue_usd = 0
        self.budget_usd = 0
        self.reserve_anchor_ts = self.activation_ts
        self.daily_end_ts = self.activation_ts + ONE_DAY
        self.daily_spent = 0
        self.yearly_end_ts = self.activation_ts + ONE_YEAR
        self.yearly_spent = 0

        # Assert the one-shot activation effects: baseline = sum of source cumulatives (0 here),
        # reserve anchored to the activation day, and both windows initialized to one window past it.
        assert (
            BuybackAllocator.Activated(activationTS=self.activation_ts, lastTotalRevenueUSD=0)
            in activate_tx.events
        )
        assert BuybackAllocator.ReserveAnchored(anchorTS=self.activation_ts) in activate_tx.events
        assert (
            BuybackAllocator.WindowRolled(
                windowDurationSeconds=ONE_DAY, newEndTS=self.daily_end_ts, previousSpentUSD=0
            )
            in activate_tx.events
        )
        assert (
            BuybackAllocator.WindowRolled(
                windowDurationSeconds=ONE_YEAR, newEndTS=self.yearly_end_ts, previousSpentUSD=0
            )
            in activate_tx.events
        )

        # Grant the allocator the ALLOCATOR_ROLE on the executor so allocate()'s onStEthAllocated
        # hook is authorized; without it every release would revert.
        self.executor.grantRole(self.executor.ALLOCATOR_ROLE(), self.allocator, from_=self.admin)

        # Role identifiers and grants. The admin holds DEFAULT_ADMIN_ROLE from the constructor, so it
        # can self-grant the operational roles: MANAGER_ROLE (recover*, removeLiquidity) on both
        # contracts and EMERGENCY_ROLE (pause/unpause) on the executor. These let the manager/emergency
        # flows run; unauthorized callers (any chain account) still exercise the AccessControl reverts.
        self.manager_role = self.executor.MANAGER_ROLE()
        self.emergency_role = self.executor.EMERGENCY_ROLE()
        self.executor.grantRole(self.manager_role, self.admin, from_=self.admin)
        self.executor.grantRole(self.emergency_role, self.admin, from_=self.admin)
        self.allocator.grantRole(self.allocator.MANAGER_ROLE(), self.admin, from_=self.admin)
        self.exec_paused = False
        self.treasury_eth = self.treasury.balance

        # Grant ALLOCATOR_ROLE to a standalone EOA too, so onStEthAllocated can be driven directly
        # (in isolation from allocate()) to cover the hook's sweep / reservation / no-forward branches.
        self.allocator_role = self.executor.ALLOCATOR_ROLE()
        self.alloc_eoa = Account.new()
        self.alloc_eoa.balance = 10 * E18
        self.executor.grantRole(self.allocator_role, self.alloc_eoa, from_=self.admin)

        # Deploy the Stonks trade stack. TWO Stonks instances are deployed so both operating modes
        # are reachable: one with receiver == TREASURY (treasury mode, forwards ALL stETH) and one
        # with receiver == executor (LP mode, forwards HALF). The executor starts in treasury mode.
        amount_converter = AmountConverterFactory.deploy(
            self.oracle_router, from_=self.admin
        ).deployAmountConverter(
            [ST_ETH.address], [LDO.address], False, from_=self.admin
        ).return_value
        stonks_factory = StonksFactory.deploy(
            self.admin, AGENT, COW_SETTLEMENT, COW_VAULT_RELAYER, from_=self.admin
        )
        # Kept for flow_deploy_stonks, which fuzzes the in-scope deployStonks entrypoint and asserts
        # the StonksDeployed event (extended with the `receiver` field for off-chain indexing).
        self.stonks_factory = stonks_factory
        self.amount_converter = amount_converter
        self.stonks_order_sample = stonks_factory.ORDER_SAMPLE()
        self.treasury_stonks = self._deploy_stonks(stonks_factory, amount_converter, self.treasury.address)
        self.lp_stonks = self._deploy_stonks(stonks_factory, amount_converter, self.executor.address)
        # The public setter is `setStonks(address)` (NatSpec: "Active Stonks instance.
        # Replaced via `setStonks`"), which internally runs the mode swap and emits the
        # `StonksAndOperatingModeSet` event.
        self.executor.setStonks(self.treasury_stonks.address, from_=self.admin)
        self._setup_validation_stonks(stonks_factory, amount_converter)
        self.default_admin_role = self.executor.DEFAULT_ADMIN_ROLE()
        # Inputs for reconstructing each Order's full GPv2Order EIP-712 hash off-chain.
        self.cow_domain_separator = bytes(ICoWSwapSettlement(COW_SETTLEMENT.address).domainSeparator())
        self.gpv2_app_data = bytes(keccak256(b"{}"))
        self._setup_order_price_subsystem(stonks_factory)

        # A SECOND fully-functional executor (its own treasury-mode Stonks with manager == it,
        # and the allocator granted ALLOCATOR_ROLE on it) so flow_set_executor_routing can verify
        # allocate() routes onStEthAllocated to a NEWLY-set executor. It is only ever the active
        # executor inside a reverted snapshot, so it never enters the tracked balance/accounting
        # mirrors (its stETH stays 0 between flows).
        self.alt_executor = BuybackExecutor.deploy(self._exec_params(), from_=self.admin)
        self.alt_executor.grantRole(self.allocator_role, self.allocator, from_=self.admin)
        self.alt_stonks = self._deploy_stonks(
            stonks_factory, amount_converter, self.treasury.address, manager=self.alt_executor.address
        )
        self.alt_executor.setStonks(self.alt_stonks.address, from_=self.admin)

        # Executor config mirror.
        self.exec_div_tol = POOL_PRICE_DIVERGENCE_TOLERANCE_BPS
        self.exec_min_order = MIN_ALLOWED_ORDER_AMOUNT
        self.exec_max_order = MAX_ALLOWED_ORDER_AMOUNT
        self.exec_min_deposit = MIN_DEPOSIT_VALUE_USD
        self.exec_max_deposit = MAX_DEPOSIT_VALUE_USD
        self.exec_bootstrap_tvl = POOL_BOOTSTRAP_MIN_TVL_USD
        self.exec_lp_mode = False
        self.exec_stonks = self.treasury_stonks.address
        self.exec_order_duration = STONKS_ORDER_DURATION
        self.last_order = Address(0)
        self.last_order_valid_to = 0
        # stETH shares held by each (still-tracked) Stonks order; pruned once swept and emptied.
        self.order_shares = {}
        self.order_hashes = {}

        # Fund the allocator with stETH from the whale so the release path is reachable. stETH is
        # tracked by SHARES: a transfer of `amount` moves getSharesByPooledEth(amount) shares, so the
        # model stays exact across rebase rounding (no rebases occur on the static fork). The LDO/stETH
        # whales are impersonated, so give them gas.
        STETH_WHALE.balance = 100 * E18
        AGENT.balance = 100 * E18
        ST_ETH.transfer(self.allocator, ALLOCATOR_FUNDING_STETH, from_=STETH_WHALE)
        self._steth_accounts = [
            self.allocator, self.executor, self.treasury_stonks, self.lp_stonks, self.treasury
        ]
        self.steth_shares = {acc.address: 0 for acc in self._steth_accounts}
        self.steth_shares[self.allocator.address] = self.lido.getSharesByPooledEth(
            ALLOCATOR_FUNDING_STETH
        )
        # Fork baseline of Lido total shares, captured lazily on the first rebase; flow_steth_rebase
        # keeps the cumulative ratio within a sane band of it so a long sequence cannot drift away.
        self._steth_total_shares_baseline = 0

        # Non-stETH token balances. Executor LDO grows via funding (and is consumed by addLiquidity
        # in a later increment); everything else starts at zero.
        self._other_tokens = [LDO, WST_ETH, self.lp_token]
        self._other_accounts = [
            self.allocator, self.executor, self.treasury, self.treasury_stonks, self.lp_stonks
        ]
        self.balances = {
            tok.address: {acc.address: 0 for acc in self._other_accounts}
            for tok in self._other_tokens
        }
        # The pool is deployed with no liquidity, so its LDO reserve starts at 0 and only the
        # executor's add/remove move it (the divergence-gate flow seeds it inside a reverted snapshot).
        self.pool_ldo_reserve = 0

        self._setup_token_rate_notifier()

    def _setup_token_rate_notifier(self) -> None:
        # TokenRateNotifier is the live bridge from a Lido rebase to StakingRevenueSource.pushTokenRate.
        # The real LidoLocator's postTokenRebaseReceiver is immutable on the fork, so a dedicated
        # source could never accept OUR notifier as its rebase caller. A controllable LidoLocatorStub
        # solves this: it returns the notifier for postTokenRebaseReceiver() while still resolving
        # lido()/stakingRouter() to the REAL mainnet contracts, so the accrual math is identical to
        # the direct pushTokenRate path. The TOKEN_RATE_PROVIDER (the only authorized caller of
        # handlePostTokenRebase) is a dedicated EOA we control.
        self.rate_provider = Account.new()
        self.rate_provider.balance = 10 * E18
        self.notifier = TokenRateNotifier.deploy(self.admin, self.rate_provider, from_=self.admin)
        assert self.notifier.owner() == self.admin.address
        assert self.notifier.TOKEN_RATE_PROVIDER() == self.rate_provider.address

        self.notifier_locator = LidoLocatorStub.deploy(from_=self.admin)
        self.notifier_locator.setLido(self.lido.address, from_=self.admin)
        self.notifier_locator.setStakingRouter(self.staking_router.address, from_=self.admin)
        self.notifier_locator.setPostTokenRebaseReceiver(self.notifier.address, from_=self.admin)

        self.notifier_source = StakingRevenueSource.deploy(
            self.oracle_router, self.notifier_locator, from_=self.admin
        )

        # Register the source as an args-bearing observer and a legacy no-args observer to exercise
        # the kind separation. Order is stable (we never remove these).
        # addObserver's signature is `addObserver(address observer, ObserverKind kind)`
        # (enum ObserverKind { NoArgs, WithArgs }). The caller MUST pass the kind explicitly; the
        # contract only VALIDATES it against ERC-165 (it does NOT auto-detect). ObserverAdded/ObserverRemoved
        # carry an indexed `kind` field, so the event assertions must include it. StakingRevenueSource
        # advertises ITokenRatePusherWithArgs -> WithArgs; NoArgsObserverStub advertises ITokenRatePusher -> NoArgs.
        self.noargs_observer = NoArgsObserverStub.deploy(from_=self.admin)
        self.reverting_observer = RevertingObserverStub.deploy(from_=self.admin)
        add_args = self.notifier.addObserver(
            self.notifier_source.address, TokenRateNotifier.ObserverKind.WithArgs, from_=self.admin
        )
        assert (
            TokenRateNotifier.ObserverAdded(
                observer=self.notifier_source.address, kind=TokenRateNotifier.ObserverKind.WithArgs
            )
            in add_args.events
        )
        add_noargs = self.notifier.addObserver(
            self.noargs_observer.address, TokenRateNotifier.ObserverKind.NoArgs, from_=self.admin
        )
        assert (
            TokenRateNotifier.ObserverAdded(
                observer=self.noargs_observer.address, kind=TokenRateNotifier.ObserverKind.NoArgs
            )
            in add_noargs.events
        )
        self.noargs_push_count = 0
        self.notifier_observer_count = 2

        # Track the notifier source like any other source so the revenue invariant validates it. It is
        # intentionally NOT registered in the allocator, so its accrual never feeds the budget.
        self.all_sources.append(self.notifier_source)
        self.pending_steth[self.notifier_source.address] = 0
        self.last_report_ts[self.notifier_source.address] = 0
        self.cumulative_usd[self.notifier_source.address] = 0

        # A StakingRouter stub reporting a 0/0 fee split (default storage), used by flow_zero_fee_split
        # to cover StakingRevenueSource.pushTokenRate's `totalFee == 0` early-return — unreachable
        # against the real mainnet router, which always returns a non-zero split.
        self.zero_fee_router = StakingRouterStub.deploy(from_=self.admin)

        # Constructor-revert doubles. Deployed once; consumed only by deploys that revert,
        # so they never enter the tracked balance/accounting mirror.
        #  - A "pool" with the correct (LDO, wstETH) coin pair but a zero price_oracle, so the
        #    TwocryptoNG signature probe fails -> InvalidCurvePoolPriceOracle.
        self.ctor_pool_price_zero = CurvePoolStub.deploy(
            LDO.address, WST_ETH.address, 0, False, from_=self.admin
        )
        #  - A wstETH whose stETH() is the zero address, paired with a pool whose coin1 points at it
        #    (so the coins check passes first) -> InvalidStEthAddress.
        self.ctor_wsteth_zero_steth = WstEthZeroStEthStub.deploy(from_=self.admin)
        self.ctor_pool_for_steth = CurvePoolStub.deploy(
            LDO.address, self.ctor_wsteth_zero_steth.address, E18, False, from_=self.admin
        )
        #  - MAX_REVENUE_SOURCES distinct ERC-165 IRevenueSource doubles, so a constructor
        #    revenueSources array of length MAX+1 trips RevenueSourceLimitReached on the last entry.
        self.ctor_limit_sources = [
            RevenueSourceStub.deploy(from_=self.admin) for _ in range(MAX_REVENUE_SOURCES)
        ]

    def _deploy_stonks(
        self, factory, amount_converter, receiver: Address, manager: Address | None = None
    ) -> Account:
        return Account(
            factory.deployStonks(
                self.executor.address if manager is None else manager,
                ST_ETH.address,
                LDO.address,
                amount_converter,
                STONKS_ORDER_DURATION,
                STONKS_MARGIN_BPS,
                STONKS_PRICE_TOLERANCE_BPS,
                STONKS_MAX_IMPROVEMENT_BPS,
                False,
                receiver,
                from_=self.admin,
            ).return_value
        )

    def _setup_validation_stonks(self, factory, amount_converter) -> None:
        # Purpose-built Stonks instances that each fail exactly one setStonks
        # validation check (checked in order: receiver -> token pair -> manager), so the revert
        # matrix can be asserted precisely. Deployed once; the setStonks reverts change no state.

        # (a) Bad receiver: receiver is neither the executor (LP) nor TREASURY. The receiver check is
        #     first, so manager (= executor) and the stETH/LDO pair are irrelevant here.
        self.bad_stonks_receiver = self._deploy_stonks(factory, amount_converter, AGENT.address)

        # (b) Bad token pair: a reversed LDO->stETH converter makes getOrderParameters() report a
        #     non-(stETH, LDO) pair; receiver = TREASURY passes the receiver check so the pair check
        #     is reached.
        converter_rev = AmountConverterFactory.deploy(
            self.oracle_router, from_=self.admin
        ).deployAmountConverter(
            [LDO.address], [ST_ETH.address], False, from_=self.admin
        ).return_value
        self.bad_stonks_pair = Account(
            factory.deployStonks(
                self.executor.address, LDO.address, ST_ETH.address, converter_rev,
                STONKS_ORDER_DURATION, STONKS_MARGIN_BPS, STONKS_PRICE_TOLERANCE_BPS,
                STONKS_MAX_IMPROVEMENT_BPS, False, self.treasury.address, from_=self.admin,
            ).return_value
        )

        # (c) Bad manager: manager != executor; receiver = TREASURY and the stETH/LDO pair pass, so
        #     only the manager check fails.
        self.bad_stonks_manager = Account(
            factory.deployStonks(
                self.admin.address, ST_ETH.address, LDO.address, amount_converter,
                STONKS_ORDER_DURATION, STONKS_MARGIN_BPS, STONKS_PRICE_TOLERANCE_BPS,
                STONKS_MAX_IMPROVEMENT_BPS, False, self.treasury.address, from_=self.admin,
            ).return_value
        )

    def _setup_order_price_subsystem(self, factory) -> None:
        # Isolated trade stack with a CONTROLLABLE Chainlink stub so the Order price-improvement /
        # price-shortfall validation branches can be driven (the static main fork's feeds never move).
        # wstETH and LDO are both USD-quoted 8-decimal feeds (no ETH bridge needed), so the only
        # input that changes between placement and validation is the stub answer.
        self.iso_registry = ChainlinkFeedRegistryStub.deploy(self.admin, self.admin, from_=self.admin)
        self._iso_set_feed(WST_ETH.address, 1500 * 10**ISO_FEED_DECIMALS)
        self._iso_set_feed(LDO.address, 2 * 10**ISO_FEED_DECIMALS)

        self.iso_router = OracleRouter.deploy(self.admin, self.iso_registry, from_=self.admin)
        self.iso_router.setTokenFeed(
            WST_ETH.address, IOracleRouter.QuoteDenomination.USD, STALENESS, True, from_=self.admin
        )
        self.iso_router.setTokenFeed(
            LDO.address, IOracleRouter.QuoteDenomination.USD, STALENESS, True, from_=self.admin
        )

        self.iso_converter = AmountConverterFactory.deploy(
            self.iso_router, from_=self.admin
        ).deployAmountConverter(
            [WST_ETH.address], [LDO.address], False, from_=self.admin
        ).return_value

        # Three variants spanning every isValidSignature branch: strict (no improvement, no
        # shortfall), capped (1% bands), uncapped (improvement always accepted, 10% shortfall band).
        self.iso_stonks_strict = self._deploy_iso_stonks(factory, 0, 0)
        self.iso_stonks_capped = self._deploy_iso_stonks(factory, 100, 100)
        self.iso_stonks_uncapped = self._deploy_iso_stonks(factory, 1000, MAX_UINT256)

        # The same three configs with allowPartialFill=True, for exercising isValidSignature's
        # partial-fill basis math (basisSellAmount = min(availableBalance, sellAmount); pro-rated
        # baselineBuyAmount = mulDiv(buyAmount, basisSellAmount, sellAmount)).
        self.iso_partial_variants = [
            (self._deploy_iso_stonks(factory, 0, 0, allow_partial=True), 0, 0),
            (self._deploy_iso_stonks(factory, 100, 100, allow_partial=True), 100, 100),
            (self._deploy_iso_stonks(factory, 1000, MAX_UINT256, allow_partial=True), 1000, MAX_UINT256),
        ]

        # A Stonks deployed with receiver == address(0): the constructor must resolve it to the AGENT
        # (an explicit NEST scope item). Assert the resolved on-chain immutable here; orders
        # minted by it (in flow_order_partial_fill's pool) further verify AGENT is baked into the order.
        self.iso_stonks_default_receiver = self._deploy_iso_stonks(factory, 100, 100, receiver=Address(0))
        assert IStonks(self.iso_stonks_default_receiver.address).RECEIVER() == AGENT.address

        # Fund a dedicated (untracked) wstETH source for placing probe orders.
        self.order_funder = Account.new()
        self.order_funder.balance = 10 * E18
        ST_ETH.transfer(self.order_funder, 500 * E18, from_=STETH_WHALE)
        ST_ETH.approve(self.wsteth, 500 * E18, from_=self.order_funder)
        self.wsteth.wrap(500 * E18, from_=self.order_funder)

    def _iso_set_feed(self, token: Address, answer_8dec: int) -> None:
        self.iso_registry.setFeed(
            token,
            USD_DENOMINATION,
            ChainlinkFeedRegistryStub.FeedStub(
                aggregator=ISO_FEED_AGGREGATOR,
                roundId=1,
                answeredInRound=1,
                decimals=ISO_FEED_DECIMALS,
                startedAt=0,
                updatedAt=0,  # 0 -> latestRoundData returns block.timestamp (always fresh)
                answer=answer_8dec,
            ),
            from_=self.admin,
        )

    def _deploy_iso_stonks(
        self, factory, price_tolerance_bps: int, max_improvement_bps: int, allow_partial: bool = False,
        receiver: Address = AGENT.address,
    ) -> Account:
        # manager = admin (also the factory ADMIN) so admin can drive placeOrder directly.
        return Account(
            factory.deployStonks(
                self.admin.address,
                WST_ETH.address,
                LDO.address,
                self.iso_converter,
                ISO_ORDER_DURATION,
                ISO_MARGIN_BPS,
                price_tolerance_bps,
                max_improvement_bps,
                allow_partial,
                receiver,
                from_=self.admin,
            ).return_value
        )

    @staticmethod
    def _iso_estimate(amount: int, wsteth_ans: int, ldo_ans: int, margin_bps: int) -> int:
        """Mirror Stonks.estimateTradeOutput for the USD-quoted, 18-decimal wstETH->LDO pair:
        expectedOut = mulDiv(amount, wstEthUsd, ldoUsd); estimate = expectedOut * (1e4 - margin)/1e4.
        Prices are the 1e18-normalized router values = 8-decimal answer * 1e10."""
        price_from = wsteth_ans * 10**10
        price_to = ldo_ans * 10**10
        expected_out = amount * price_from // price_to
        return expected_out * (MAX_BASIS_POINTS - margin_bps) // MAX_BASIS_POINTS

    def _predict_isvalidsig(
        self, sell: int, buy: int, basis: int, current_est: int, price_tol: int, max_improve: int
    ):
        """Mirror Order.isValidSignature for a live, uncancelled order (correct hash, signatures
        unpaused). `basis` is basisSellAmount: == sell for a full (non-partial) order, or
        min(availableBalance, sell) for a partial fill; `current_est` = estimateTradeOutput(basis).
        Returns (\"magic\", None) or (\"revert\", error)."""
        tol = ERC1271_AMOUNT_EQUALITY_TOLERANCE
        if current_est == 0:
            return "revert", Order.ZeroQuotableAmount(basisSellAmount=basis)
        baseline = buy * basis // sell  # Math.mulDiv(buyAmount, basisSellAmount, sellAmount)
        if abs(current_est - baseline) <= tol:
            return "magic", None
        orig_price = buy * 10**18 // sell
        curr_price = current_est * 10**18 // basis
        if orig_price == 0:
            return "revert", Order.PriceShortfallExceedsTolerance(
                minAcceptableBuyAmount=baseline, actualBuyAmount=current_est
            )
        if curr_price == orig_price:
            return "magic", None
        if abs(curr_price - orig_price) <= tol:
            return "magic", None
        if curr_price > orig_price:  # price improvement
            if max_improve == MAX_UINT256:
                return "magic", None
            if max_improve == 0:
                return "revert", Order.PriceImprovementRejectedInStrictMode(
                    expectedBuyAmount=baseline, actualBuyAmount=current_est
                )
            improvement_bps = (curr_price - orig_price) * MAX_BASIS_POINTS // orig_price
            if improvement_bps > max_improve:
                max_allowed = baseline * (MAX_BASIS_POINTS + max_improve) // MAX_BASIS_POINTS
                if current_est > max_allowed + tol:
                    return "revert", Order.PriceImprovementExceedsLimit(
                        maxAllowedBuyAmount=max_allowed, actualBuyAmount=current_est
                    )
            return "magic", None
        # price shortfall
        if price_tol == 0:
            return "revert", Order.PriceShortfallExceedsTolerance(
                minAcceptableBuyAmount=baseline, actualBuyAmount=current_est
            )
        shortfall_bps = (orig_price - curr_price) * MAX_BASIS_POINTS // orig_price
        if shortfall_bps > price_tol:
            max_tolerated = baseline * price_tol // MAX_BASIS_POINTS
            min_acceptable = baseline - max_tolerated
            if min_acceptable > current_est + tol:
                return "revert", Order.PriceShortfallExceedsTolerance(
                    minAcceptableBuyAmount=min_acceptable, actualBuyAmount=current_est
                )
        return "magic", None

    def _configure_oracle_feeds(self) -> None:
        self.oracle_router.setEthUsdBridge(STALENESS, from_=self.admin)
        self.oracle_router.setTokenFeed(
            LDO.address, IOracleRouter.QuoteDenomination.ETH, STALENESS, True, from_=self.admin
        )
        self.oracle_router.setTokenFeed(
            ST_ETH.address, IOracleRouter.QuoteDenomination.ETH, STALENESS, True, from_=self.admin
        )

    def _deploy_curve_pool(self) -> ICurveTwocrypto:
        ldo_usd, steth_usd = self.oracle_router.getUsdPrices(LDO.address, ST_ETH.address)
        steth_per_token = IWstETH(WST_ETH.address).stEthPerToken()
        wsteth_usd = steth_usd * steth_per_token // E18
        initial_price = wsteth_usd * E18 // ldo_usd

        pool_addr = CURVE_TWOCRYPTO_FACTORY.deploy_pool(
            "NEST LDO/wstETH",
            "NESTLDOWST",
            [LDO.address, WST_ETH.address],
            0,
            CURVE_A,
            CURVE_GAMMA,
            CURVE_MID_FEE,
            CURVE_OUT_FEE,
            CURVE_FEE_GAMMA,
            CURVE_ALLOWED_EXTRA_PROFIT,
            CURVE_ADJUSTMENT_STEP,
            CURVE_MA_EXP_TIME,
            initial_price,
            from_=self.admin,
        ).return_value

        pool = ICurveTwocrypto(pool_addr)
        assert pool.coins(0) == LDO.address and pool.coins(1) == WST_ETH.address
        return pool

    # ------------------------------------------------------------ local model

    def _try_steth_price(self) -> int | None:
        """stETH/USD price from the oracle, or None when the feed read reverts (e.g. stale)."""
        with may_revert() as ex:
            price, _ = self.oracle_router.getUsdPrices(ST_ETH.address, ST_ETH.address)
        if ex.value is not None:
            return None
        return price

    def _expected_reserve(self, now: int) -> int:
        if now < self.reserve_anchor_ts:
            return 0
        days = (now - self.reserve_anchor_ts) // ONE_DAY
        return self.reserve_daily_rate * (days + 1)

    def _apply_checkpoint(self, now: int):
        """Mirror BuybackAllocator._checkpoint() into local state. Returns the Checkpoint event
        fields (lastTotalRevenueUSD, reserveUSD, budgetDeltaUSD, budgetUSD)."""
        total_rev = sum(self.cumulative_usd[s.address] for s in self.revenue_sources)
        reserve = self._expected_reserve(now)
        surplus = total_rev - self.last_total_revenue_usd - reserve
        delta = _trunc_div(surplus * self.surplus_share_bp, MAX_BASIS_POINTS)
        self.budget_usd += delta
        self.last_total_revenue_usd = total_rev
        self.reserve_anchor_ts = (now // ONE_DAY) * ONE_DAY + ONE_DAY
        return total_rev, reserve, delta, self.budget_usd

    def _assert_checkpoint_events(self, tx, total_rev: int, reserve: int, delta: int, budget: int) -> None:
        assert (
            BuybackAllocator.Checkpoint(
                lastTotalRevenueUSD=total_rev,
                reserveUSD=reserve,
                budgetDeltaUSD=delta,
                budgetUSD=budget,
            )
            in tx.events
        )
        assert BuybackAllocator.ReserveAnchored(anchorTS=self.reserve_anchor_ts) in tx.events

    def _steth_balance(self, acc: Account) -> int:
        """Modeled stETH balance = getPooledEthByShares(tracked shares), matching the contract."""
        return self.lido.getPooledEthByShares(self.steth_shares[acc.address])

    def _steth_transfer(self, src: Account, dst: Address, amount: int) -> None:
        """Mirror a stETH transfer: it moves getSharesByPooledEth(amount) shares (Lido semantics)."""
        moved = self.lido.getSharesByPooledEth(amount)
        self.steth_shares[src.address] -= moved
        self.steth_shares[dst] += moved

    def _steth_rebase(self, bps: int) -> bool:
        """Simulate a Lido rebase: scale pooledEth-per-share by ~(1 + bps/1e4). bps>0 = rewards
        (balances up), bps<0 = slashing (balances down). A real rebase moves total pooled ether with
        total shares fixed; we instead scale the total-shares half of the packed shares slot
        (preserving external shares in high128) with pooled ether held fixed — observationally
        identical for every view the system reads (balanceOf / getPooledEthByShares /
        getSharesByPooledEth are all ratio-based). NO mirror is touched: stETH is tracked as SHARES, so
        a fixed share balance is simply revalued, and every stETH conversion in the model already reads
        the LIVE rate. To stop a long sequence from drifting the ratio away, the cumulative total-shares
        value is held within [baseline/3, baseline*2] (ratio in ~[0.5x, 3x]); a move that would exceed
        the band is skipped. Returns whether the rebase was applied. (set_storage_at on this LIVE slot
        reaches revm execution — verified against getPooledEthByShares.)"""
        raw = int.from_bytes(
            chain.chain_interface.get_storage_at(str(ST_ETH.address), STETH_TOTAL_SHARES_SLOT), "big"
        )
        total_shares, external_shares = raw & MASK128, raw >> 128
        if self._steth_total_shares_baseline == 0:
            self._steth_total_shares_baseline = total_shares
        new_total = total_shares * MAX_BASIS_POINTS // (MAX_BASIS_POINTS + bps)
        if not (self._steth_total_shares_baseline // 3 <= new_total <= self._steth_total_shares_baseline * 2):
            return False  # would drift the ratio too far from the fork baseline
        packed = (external_shares << 128) | (new_total & MASK128)
        chain.chain_interface.set_storage_at(
            str(ST_ETH.address), STETH_TOTAL_SHARES_SLOT, packed.to_bytes(32, "big")
        )
        return True

    def _main_estimate(self, amount: int) -> int | None:
        """Independent mirror of Stonks.estimateTradeOutput for the main stETH->LDO trade stack,
        computed from the OUT-OF-SCOPE OracleRouter prices instead of re-quoting the in-scope
        estimateTradeOutput (which would be tautological — placeOrder derives minBuyAmount from the
        very same call). stETH and LDO are both 18-decimal, so AmountConverter.getExpectedOut reduces
        to mulDiv(amount, stEthUsd, ldoUsd) (decimalsDiff == 0); the Stonks margin then gives
        estimate = expectedOut * (1e4 - margin) / 1e4. Both main Stonks use STONKS_MARGIN_BPS.
        Returns None exactly when the contract's estimate would revert (oracle stale, or a USD price
        is zero -> PriceFromUsdZero/PriceToUsdZero), so placeOrder/isValidSignature also fail."""
        if amount == 0:
            return None
        prices = self._try_ldo_steth_prices()
        if prices is None:
            return None
        ldo_usd, steth_usd = prices
        # getExpectedOut(stETH, LDO): priceFrom = stEthUsd (base), priceTo = ldoUsd (quote).
        expected_out = amount * steth_usd // ldo_usd
        return expected_out * (MAX_BASIS_POINTS - STONKS_MARGIN_BPS) // MAX_BASIS_POINTS

    def _maybe_sweep_order(self, now: int, tx, recover_to: Address) -> None:
        """Mirror BuybackExecutor._sweepExpiredOrder(): clears an expired tracked order, emits
        StaleOrderCleared, and recovers its residual stETH to `recover_to` (the order's creating
        Stonks). No-op for a live order. `recover_to` is the active Stonks for the sweep inside
        onStEthAllocated/placeOrder, but the PREVIOUS Stonks for the sweep inside a mode switch."""
        order = self.last_order
        if order == Address(0) or now <= self.last_order_valid_to:
            return
        self.last_order = Address(0)
        self.last_order_valid_to = 0
        assert BuybackExecutor.StaleOrderCleared(order=order) in tx.events
        residual = self.lido.getPooledEthByShares(self.order_shares.get(order, 0))
        if residual >= MIN_ORDER_RESIDUAL_TO_RECOVER:
            moved = self.lido.getSharesByPooledEth(residual)
            self.order_shares[order] -= moved
            self.steth_shares[recover_to] += moved
        # The order is emptied (full balance recovered) and no longer tracked; drop it.
        self.order_shares.pop(order, None)

    @staticmethod
    def _gpv2_word(v) -> bytes:
        """Left-pad a value to a 32-byte EIP-712 word (bool/int/bytes/Address)."""
        if isinstance(v, bool):
            return (1 if v else 0).to_bytes(32, "big")
        if isinstance(v, int):
            return v.to_bytes(32, "big")
        if isinstance(v, (bytes, bytearray)):
            return bytes(v).rjust(32, b"\x00")
        return bytes.fromhex(str(v)[2:]).rjust(32, b"\x00")  # Address

    def _gpv2_order_hash(
        self, sell_token, buy_token, receiver, sell_amount: int, buy_amount: int, valid_to: int,
        partially_fillable: bool = STONKS_ALLOW_PARTIAL_FILL,
    ) -> bytes:
        """Reconstruct the GPv2Order EIP-712 signing hash the Order bakes in, mirroring
        GPv2Order.hash(): structHash = keccak256(TYPE_HASH || 12 fields), then
        keccak256(0x1901 || domainSeparator || structHash). The non-detail fields are the contract's
        baked constants (appData == keccak('{}'), feeAmount == 0, kind == sell, partiallyFillable ==
        the source Stonks' ALLOW_PARTIAL_FILL, sellTokenBalance == buyTokenBalance == erc20)."""
        struct_buf = b"".join([
            GPV2_TYPE_HASH,
            self._gpv2_word(sell_token),
            self._gpv2_word(buy_token),
            self._gpv2_word(receiver),
            self._gpv2_word(sell_amount),
            self._gpv2_word(buy_amount),
            self._gpv2_word(valid_to),
            self.gpv2_app_data,
            self._gpv2_word(0),  # feeAmount
            GPV2_KIND_SELL,
            self._gpv2_word(partially_fillable),
            GPV2_BALANCE_ERC20,  # sellTokenBalance
            GPV2_BALANCE_ERC20,  # buyTokenBalance
        ])
        struct_hash = bytes(keccak256(struct_buf))
        return bytes(keccak256(b"\x19\x01" + self.cow_domain_separator + struct_hash))

    def _try_ldo_steth_prices(self):
        """Mirror _tryGetLdoStEthUsdPrices: (ldoUsd, stEthUsd) or None when unavailable/zero."""
        with may_revert() as ex:
            ldo_usd, steth_usd = self.oracle_router.getUsdPrices(LDO.address, ST_ETH.address)
        if ex.value is not None or ldo_usd == 0 or steth_usd == 0:
            return None
        return ldo_usd, steth_usd

    def _compute_lp_free_steth(self) -> int:
        """Mirror BuybackExecutor._computeLpModeFreeStEth(): the LP-mode stETH available to forward,
        reserving the stETH-value of held LDO plus the stETH sitting on Stonks and the tracked order."""
        ldo_bal = self.balances[LDO.address][self.executor.address]
        ldo_in_steth = 0
        if ldo_bal > 0:
            prices = self._try_ldo_steth_prices()
            if prices is None:
                return 0
            ldo_usd, steth_usd = prices
            ldo_in_steth = ldo_bal * ldo_usd // steth_usd
        order_balance = (
            0 if self.last_order == Address(0)
            else self.lido.getPooledEthByShares(self.order_shares.get(self.last_order, 0))
        )
        exec_steth = self._steth_balance(self.executor)
        stonks_steth = self.lido.getPooledEthByShares(self.steth_shares[self.exec_stonks])
        free = max(0, exec_steth - ldo_in_steth)
        free = max(0, free - stonks_steth)
        return max(0, free - order_balance)

    def _access_control_error(self, account: Account, role: bytes) -> Error:
        """OZ 4.x AccessControl revert string for a missing role (lowercase hex, 32-byte role)."""
        return Error(
            f"AccessControl: account {str(account.address).lower()} is missing role 0x{role.hex()}"
        )

    def _exec_params(self, **overrides) -> BuybackExecutor.InitParams:
        """A fully-valid BuybackExecutor.InitParams with single fields overridden, for asserting the
        constructor guard ladder."""
        base = BuybackExecutor.InitParams(
            admin=self.admin.address,
            treasury=self.treasury.address,
            wstEth=WST_ETH.address,
            ldo=LDO.address,
            oracleRouter=self.oracle_router.address,
            curvePoolAndToken=self.curve_pool.address,
            poolPriceDivergenceToleranceBps=POOL_PRICE_DIVERGENCE_TOLERANCE_BPS,
            minAllowedOrderAmount=MIN_ALLOWED_ORDER_AMOUNT,
            maxAllowedOrderAmount=MAX_ALLOWED_ORDER_AMOUNT,
            minDepositValueUsd=MIN_DEPOSIT_VALUE_USD,
            maxDepositValueUsd=MAX_DEPOSIT_VALUE_USD,
            poolBootstrapMinTvlUsd=POOL_BOOTSTRAP_MIN_TVL_USD,
        )
        return dataclasses.replace(base, **overrides)

    def _alloc_params(self, **overrides) -> BuybackAllocator.ConstructorParams:
        """A fully-valid BuybackAllocator.ConstructorParams with single fields overridden, for
        asserting the constructor guard ladder."""
        base = BuybackAllocator.ConstructorParams(
            admin=self.admin.address,
            treasury=self.treasury.address,
            stEth=ST_ETH.address,
            oracleRouter=self.oracle_router.address,
            executor=self.executor.address,
            dailyCapUSD=DAILY_CAP_USD,
            yearlyCapUSD=YEARLY_CAP_USD,
            reserveDailyRateUSD=RESERVE_DAILY_RATE_USD,
            minStEthPriceUSD=MIN_STETH_PRICE_USD,
            minSpendPerCallUSD=MIN_SPEND_PER_CALL_USD,
            surplusShareBP=SURPLUS_SHARE_BP,
            revenueSources=[self.all_sources[0].address],
        )
        return dataclasses.replace(base, **overrides)

    def _predict_add_liquidity(self, block: Literal["latest", "pending"] = "latest"):
        """Mirror BuybackExecutor._evaluateAddLiquidityGates(): the eligibility status, the balanced,
        capped (ldoAmount, stEthAmount, depositValueUsd), and the exact PoolPriceDivergenceTooHigh
        error (or None). The pool EMA / TVL terms read the live Curve pool and wstETH rate (external,
        un-modelable dependencies). `price_oracle()` is a *time-decaying* EMA, so when it is not at rest
        (e.g. after flow_steth_rebase shifts stEthPerToken and pushes this path into the divergence
        branch) it differs by a sub-bp between the prediction read and the one-block-later tx. Callers
        that follow the prediction with a state-changing tx pass block="pending" so the EMA is read at
        exactly the timestamp the tx executes at (pending == next mined block; verified); callers that
        compare against a same-block eth_call view (flow_keeper_views) keep the default "latest"."""
        S = BuybackExecutor.AddLiquidityStatus
        if not self.exec_lp_mode:
            return S.NotInLpMode, 0, 0, 0, None
        ldo_balance = self.balances[LDO.address][self.executor.address]
        if ldo_balance == 0:
            return S.ZeroLdoBalance, 0, 0, 0, None
        steth_balance = self._steth_balance(self.executor)
        if steth_balance == 0:
            return S.ZeroStEthBalance, 0, 0, 0, None
        prices = self._try_ldo_steth_prices()
        if prices is None:
            return S.OraclePriceUnavailable, 0, 0, 0, None
        ldo_usd, steth_usd = prices
        oracle_ldo_per_steth = steth_usd * self.price_unit // ldo_usd
        if oracle_ldo_per_steth == 0:
            return S.InvalidOraclePrice, 0, 0, 0, None
        # Pool-EMA vs oracle divergence gate (bypassed below the bootstrap TVL). Read at `block` so the
        # time-decaying EMA matches the executing tx (see docstring).
        pool_ema = self.curve_pool.price_oracle(block=block) * self.price_unit // self.wsteth.stEthPerToken(block=block)
        diff = abs(pool_ema - oracle_ldo_per_steth)
        divergence_bps = -(-(diff * MAX_BASIS_POINTS) // oracle_ldo_per_steth)  # ceil
        if divergence_bps > self.exec_div_tol:
            ldo_reserve = self.curve_pool.balances(0, block=block)
            steth_reserve = self.wsteth.getStETHByWstETH(self.curve_pool.balances(1, block=block), block=block)
            pool_tvl = (
                ldo_reserve * ldo_usd // self.price_unit
                + steth_reserve * steth_usd // self.price_unit
            )
            if pool_tvl >= self.exec_bootstrap_tvl:
                div_error = BuybackExecutor.PoolPriceDivergenceTooHigh(
                    poolPrice=pool_ema,
                    oraclePrice=oracle_ldo_per_steth,
                    divergenceBps=divergence_bps,
                    toleranceBps=self.exec_div_tol,
                )
                return S.PoolPriceDivergenceTooHigh, 0, 0, 0, div_error
        # Balanced amounts, sized by the smaller-USD side.
        ldo_usd_value = ldo_balance * ldo_usd // self.price_unit
        steth_usd_value = steth_balance * steth_usd // self.price_unit
        if ldo_usd_value <= steth_usd_value:
            ldo_amount = ldo_balance
            steth_amount = ldo_balance * ldo_usd // steth_usd
            deposit_value_usd = ldo_usd_value * 2
        else:
            steth_amount = steth_balance
            ldo_amount = steth_balance * steth_usd // ldo_usd
            deposit_value_usd = steth_usd_value * 2
        if deposit_value_usd < self.exec_min_deposit:
            return S.DepositValueBelowMinimum, ldo_amount, steth_amount, deposit_value_usd, None
        cap = self.exec_max_deposit
        if deposit_value_usd > cap:
            ldo_amount = ldo_amount * cap // deposit_value_usd
            steth_amount = steth_amount * cap // deposit_value_usd
        return S.Eligible, ldo_amount, steth_amount, deposit_value_usd, None

    def _predict_available_liquidity(self) -> tuple[int, int]:
        """Mirror BuybackExecutor.getAvailableLiquidity(): the UNCAPPED balanced (ldoAmount,
        stEthAmount) pair sized by the smaller-USD side at the oracle prices, or (0, 0) on a zero
        balance / unavailable oracle. Unlike _predict_add_liquidity it is NOT gated on LP mode and
        applies neither the minimum nor the max-cap (it is the raw _computeBalancedAmounts output)."""
        ldo_balance = self.balances[LDO.address][self.executor.address]
        if ldo_balance == 0:
            return 0, 0
        steth_balance = self._steth_balance(self.executor)
        if steth_balance == 0:
            return 0, 0
        prices = self._try_ldo_steth_prices()
        if prices is None:
            return 0, 0
        ldo_usd, steth_usd = prices
        ldo_usd_value = ldo_balance * ldo_usd // self.price_unit
        steth_usd_value = steth_balance * steth_usd // self.price_unit
        if ldo_usd_value <= steth_usd_value:
            return ldo_balance, ldo_balance * ldo_usd // steth_usd
        return steth_balance * steth_usd // ldo_usd, steth_balance

    def _fund_executor_for_lp_deposit(self) -> None:
        """Top the executor's LDO + stETH up so a balanced deposit comfortably clears the
        CURRENT minDepositValueUsd at the LIVE oracle prices (price-agnostic — the fork's prices are
        unknown), reliably driving the Eligible addLiquidity path. Feasibility-capped so an extreme
        fuzzed min never tries to drain the LDO/stETH whales (those rare calls fall through to the
        below-min branch, still asserted).
        Mirrored exactly; a plain token transfer never moves the pool, so the subsequent
        _predict_add_liquidity reads the same balances + at-rest EMA the tx will."""
        prices = self._try_ldo_steth_prices()
        if prices is None:
            return
        ldo_usd, steth_usd = prices
        if ldo_usd == 0 or steth_usd == 0:
            return
        # Each side >= the current minimum deposit value (with a $2k floor and 1.5x margin) so
        # depositValueUsd = 2 * min(side) comfortably exceeds minDepositValueUsd.
        per_side_usd = max(self.exec_min_deposit, 2_000 * E18) * 3 // 2
        ldo_target = per_side_usd * self.price_unit // ldo_usd
        steth_target = per_side_usd * self.price_unit // steth_usd
        # Feasibility cap (LDO from the DAO agent, stETH from the wstETH whale).
        if ldo_target > 200_000 * E18 or steth_target > 1_000 * E18:
            return
        cur_ldo = self.balances[LDO.address][self.executor.address]
        if cur_ldo < ldo_target:
            LDO.transfer(self.executor, ldo_target - cur_ldo, from_=AGENT)
            self.balances[LDO.address][self.executor.address] += ldo_target - cur_ldo
        cur_steth = self._steth_balance(self.executor)
        if cur_steth < steth_target:
            add = steth_target - cur_steth
            ST_ETH.transfer(self.executor, add, from_=STETH_WHALE)
            self.steth_shares[self.executor.address] += self.lido.getSharesByPooledEth(add)

    def _assert_add_liquidity_outcome(
        self, caller, status, ldo_amount, steth_amount, deposit_value_usd, div_error, ex, tx, *,
        persist: bool,
    ) -> str | None:
        """Assert addLiquidity's outcome against the predicted status and (when persist) apply the
        executor LDO / stETH(shares) / LP balance deltas. Shared by flow_add_liquidity (persist=True)
        and the snapshot-isolated divergence-gate flow (persist=False)."""
        S = BuybackExecutor.AddLiquidityStatus
        if status == S.NotInLpMode:
            assert ex.value == BuybackExecutor.NotInLpMode()
            return "not in lp mode"
        if status == S.ZeroLdoBalance:
            assert ex.value == BuybackExecutor.ZeroLdoBalance()
            return "zero ldo"
        if status == S.ZeroStEthBalance:
            assert ex.value == BuybackExecutor.ZeroStEthBalance()
            return "zero steth"
        if status == S.OraclePriceUnavailable:
            assert ex.value == BuybackExecutor.OraclePriceUnavailable()
            return "oracle unavailable"
        if status == S.InvalidOraclePrice:
            assert ex.value == BuybackExecutor.InvalidOraclePrice()
            return "invalid oracle price"
        if status == S.PoolPriceDivergenceTooHigh:
            # Exact error (poolPrice / oraclePrice / divergenceBps / toleranceBps), deterministic
            # because the gate is only ever asserted while the pool EMA is at rest.
            assert ex.value == div_error
            return "divergence too high"
        if status == S.DepositValueBelowMinimum:
            assert ex.value == BuybackExecutor.DepositValueBelowMinimum(
                depositValueUsd=deposit_value_usd, minDepositValueUsd=self.exec_min_deposit
            )
            return "below min deposit"

        # Eligible status still wraps stEthAmount via wstETH.wrap, which reverts on a zero amount
        # (only reachable under extreme max-cap down-scaling). Guard it so the assertion stays exact.
        if steth_amount == 0:
            assert ex.value == Error("wstETH: can't wrap zero stETH")
            return "eligible but zero wrap"

        # Eligible: wrap stEthAmount (mints getSharesByPooledEth(stEthAmount) wstETH == the deposited
        # wstEth) and deposit it with ldoAmount. lpTokensMinted is read from the tx.
        assert ex.value is None
        wsteth_minted = self.lido.getSharesByPooledEth(steth_amount)
        lp_minted = tx.return_value
        assert lp_minted > 0
        assert (
            BuybackExecutor.LiquidityAdded(
                caller=caller.address,
                ldoAmount=ldo_amount,
                wstEthAmount=wsteth_minted,
                lpTokensMinted=lp_minted,
            )
            in tx.events
        )
        if persist:
            # LDO leaves the executor for the pool; the wrapped stETH (in shares) leaves too; LP arrives.
            self.balances[LDO.address][self.executor.address] -= ldo_amount
            self.steth_shares[self.executor.address] -= wsteth_minted
            self.balances[self.lp_token.address][self.executor.address] += lp_minted
            # The pool's internal LDO reserve grows by exactly the deposited LDO (no fee on a balanced
            # oracle-ratio deposit; LDO is not fee-on-transfer).
            self.pool_ldo_reserve += ldo_amount
        logger.info(f"addLiquidity {ldo_amount} LDO + {wsteth_minted} wstETH -> {lp_minted} LP")
        return None

    @staticmethod
    def _window_unspent(now: int, cap: int, end_ts: int, spent: int) -> int:
        # _windowSpent counts as 0 once the window has ended; _windowUnspent saturating-subtracts.
        effective = 0 if now >= end_ts else spent
        return cap - effective if cap > effective else 0

    def _predict_spendable(self, now: int, available: int):
        """Mirror BuybackAllocator._spendable(): the eligibility status, the spend amounts, and (on
        the Eligible path) a low-cardinality label naming which clamp bound the release — one of
        "budget-bound", "yearly-cap-bound", "daily-cap-bound", "balance-bound". The label
        is "" on every skip path."""
        S = BuybackAllocator.AllocationStatus
        if available == 0:
            return S.NoAvailableBudget, 0, 0, ""
        price = self._try_steth_price()
        if price is None:
            return S.QuoteUnavailable, 0, 0, ""
        if price < self.min_steth_price:
            return S.StEthPriceBelowMin, 0, 0, ""
        yearly_unspent = self._window_unspent(now, self.yearly_cap, self.yearly_end_ts, self.yearly_spent)
        daily_unspent = self._window_unspent(now, self.daily_cap, self.daily_end_ts, self.daily_spent)
        after_yearly = min(available, yearly_unspent)
        spend_usd = min(after_yearly, daily_unspent)
        if spend_usd == 0:
            return S.WindowCapReached, 0, 0, ""
        spend_steth = spend_usd * self.price_unit // price
        balance = self._steth_balance(self.allocator)
        balance_bound = spend_steth > balance
        spend_steth = min(spend_steth, balance)
        spend_usd = spend_steth * price // self.price_unit
        if spend_usd < self.min_spend_per_call:
            return S.AllocationBelowMin, 0, 0, ""
        # Binding-clamp precedence: the balance clamp (step C) overrides any USD-level cap; otherwise
        # the daily then yearly cap if it strictly cut the budget, else the budget itself.
        if balance_bound:
            label = "balance-bound"
        elif daily_unspent < after_yearly:
            label = "daily-cap-bound"
        elif yearly_unspent < available:
            label = "yearly-cap-bound"
        else:
            label = "budget-bound"
        return S.Eligible, spend_usd, spend_steth, label

    def _roll_window_and_assert(self, tx, kind: str, dur: int, now: int, spend: int) -> None:
        """Mirror BuybackAllocator._rollWindow() and assert WindowRolled when the window rolls."""
        if kind == "daily":
            end_ts, spent = self.daily_end_ts, self.daily_spent
        else:
            end_ts, spent = self.yearly_end_ts, self.yearly_spent
        if now >= end_ts:
            new_end = self.activation_ts + ((now - self.activation_ts) // dur + 1) * dur
            assert (
                BuybackAllocator.WindowRolled(
                    windowDurationSeconds=dur, newEndTS=new_end, previousSpentUSD=spent
                )
                in tx.events
            )
            end_ts, spent = new_end, 0
        spent += spend
        if kind == "daily":
            self.daily_end_ts, self.daily_spent = end_ts, spent
        else:
            self.yearly_end_ts, self.yearly_spent = end_ts, spent

    def _mirror_source_push(
        self, source: StakingRevenueSource, report_ts: int, shares: int, tx
    ) -> str:
        """Mirror StakingRevenueSource.pushTokenRate accrual for `tx` (which may be a direct call or
        a TokenRateNotifier.handlePostTokenRebase forward) and assert the source's events. Treasury
        slice + share->stETH use the live StakingRouter fee split and Lido rate, identical to the
        contract. Updates the source's pending / lastReport mirror. Returns a short status string."""
        last = self.last_report_ts[source.address]
        accrued = any(
            isinstance(e, StakingRevenueSource.RevenueAccumulatedInStEth) for e in tx.events
        )
        if report_ts <= last:
            # Replay/duplicate: watermark unchanged, no accrual.
            assert not accrued
            return "replay"

        # Watermark advances.
        self.last_report_ts[source.address] = report_ts

        modules_fee, treasury_fee, _ = self.staking_router.getStakingFeeAggregateDistribution()
        total_fee = modules_fee + treasury_fee
        if shares == 0 or total_fee == 0:
            assert not accrued
            return "no accrual"

        treasury_shares = shares * treasury_fee // total_fee
        treasury_steth = self.lido.getPooledEthByShares(treasury_shares)
        new_pending = self.pending_steth[source.address] + treasury_steth
        assert (
            StakingRevenueSource.RevenueAccumulatedInStEth(
                stEthAmount=treasury_steth, pendingRevenueStEth=new_pending
            )
            in tx.events
        )
        self.pending_steth[source.address] = new_pending
        return "accrued"

    def _random_fee_shares(self) -> int:
        """A `sharesMintedAsFees` amount for a rebase. 20% returns 0 to exercise the no-accrual guard;
        otherwise log-tiered across 1e15..1e24 so the resulting revenue spans well below and well above
        the daily reserve ($10k/day). This makes the signed budgetUSD oscillate around zero — exercising
        both the Eligible release AND the NoAvailableBudget pause + "climb back out of the hole"
        recovery — instead of staying unbounded-positive after the first huge convert. The
        top decade still reaches the cap-clamped path where a giant budget is throttled by the caps."""
        if random.random() < 0.2:
            return 0
        exp = random_int(15, 23)
        return random_int(10**exp, 10 ** (exp + 1))

    # ------------------------------------------------------------ HIGH: revenue

    @flow()
    def flow_push_token_rate(self) -> str | None:
        if not self.revenue_sources:
            return "no sources"
        source = random.choice(self.revenue_sources)
        now_ts = chain.blocks["latest"].timestamp
        last = self.last_report_ts[source.address]

        # Unauthorized caller: only LidoLocator.postTokenRebaseReceiver() may call.
        if random.random() < 0.15:
            caller = random_account()
            if caller != self.rebase_receiver:
                with may_revert() as ex:
                    source.pushTokenRate(
                        now_ts + random_int(1, 1000), 0, 0, 0, 0, 0, random_int(0, E18), from_=caller
                    )
                assert ex.value == StakingRevenueSource.UnauthorizedCaller(caller=caller.address)
                return "unauthorized"

        # Pick a report timestamp: stale (replay guard) or strictly-advancing.
        if random.random() < 0.25:
            report_ts = max(0, last - random_int(0, 100))  # <= last -> replay
        else:
            report_ts = max(last + 1, now_ts) + random_int(0, 1000)

        shares = self._random_fee_shares()

        tx = source.pushTokenRate(report_ts, 0, 0, 0, 0, 0, shares, from_=self.rebase_receiver)

        status = self._mirror_source_push(source, report_ts, shares, tx)
        logger.info(f"pushTokenRate report_ts={report_ts} shares={shares} -> {status} on {source.address}")

    @flow()
    def flow_convert_pending_revenue(self) -> str | None:
        # Settle any source (including the notifier-fed one, which accrues via handlePostTokenRebase).
        # The settlement is pure accounting (no token moves); cumulative growth on a source that is
        # not registered in the allocator never feeds the budget, which the invariants verify.
        if not self.all_sources:
            return "no sources"
        # Prefer a source that actually holds pending revenue, so the convert is a real settlement that
        # grows cumulative (and, for registered sources, the budget) instead of a no-op empty bucket —
        # empty buckets otherwise dominated and starved the allocate release path. The
        # unbiased remainder still covers the empty-bucket no-op and the unregistered notifier source.
        funded = [s for s in self.all_sources if self.pending_steth[s.address] > 0]
        if funded and random.random() < 0.8:
            source = random.choice(funded)
        else:
            source = random.choice(self.all_sources)
        pending = self.pending_steth[source.address]

        with may_revert() as ex:
            tx = source.convertPendingRevenueToUSD(from_=random_account())

        if pending == 0:
            # Empty bucket: no-op, no event, no state change.
            assert ex.value is None
            assert not any(
                isinstance(e, StakingRevenueSource.PendingRevenueConverted) for e in tx.events
            )
            return

        if ex.value is not None:
            # The oracle read reverted; the pending bucket must be preserved (state rolled back).
            assert isinstance(ex.value, _ORACLE_READ_ERRORS)
            return "oracle unavailable"

        price = self._try_steth_price()
        assert price is not None and price > 0
        revenue_usd = pending * price // self.price_unit
        new_cumulative = self.cumulative_usd[source.address] + revenue_usd
        assert (
            StakingRevenueSource.PendingRevenueConverted(
                stEthConverted=pending, stEthUsdPrice=price, revenueUSD=revenue_usd
            )
            in tx.events
        )
        assert (
            StakingRevenueSource.RevenueAdded(
                amountUSD=revenue_usd, cumulativeRevenueUSD=new_cumulative
            )
            in tx.events
        )
        self.cumulative_usd[source.address] = new_cumulative
        self.pending_steth[source.address] = 0
        logger.info(f"converted {pending} stETH -> ${revenue_usd} on {source.address}")

    # ------------------------------------------------- HIGH: TokenRateNotifier (rebase bridge)

    @flow()
    def flow_notifier_rebase(self) -> str | None:
        # Drive a rebase payload through TokenRateNotifier.handlePostTokenRebase. The notifier
        # forwards the FULL payload to the args-bearing source (which accrues the treasury slice via
        # pushTokenRate) and the parameterless pushTokenRate() to the legacy no-args observer.
        source = self.notifier_source
        last = self.last_report_ts[source.address]
        now_ts = chain.blocks["latest"].timestamp

        # Pick a report timestamp: stale (replay guard) or strictly-advancing.
        if random.random() < 0.25:
            report_ts = max(0, last - random_int(0, 100))  # <= last -> replay
        else:
            report_ts = max(last + 1, now_ts) + random_int(0, 1000)
        shares = self._random_fee_shares()
        # Remaining payload fields are forwarded verbatim but ignored by this source; vary them so
        # the forwarding is exercised with non-trivial values.
        time_elapsed = random_int(0, ONE_DAY)
        pre_shares = random_int(10**26, 10**27)
        pre_ether = random_int(10**26, 10**27)
        post_shares = pre_shares + random_int(0, 10**22)
        post_ether = pre_ether + random_int(0, 10**22)

        # Unauthorized caller: only TOKEN_RATE_PROVIDER may drive the notifier.
        if random.random() < 0.15:
            caller = random_account()
            if caller != self.rate_provider:
                with may_revert() as ex:
                    self.notifier.handlePostTokenRebase(
                        report_ts, time_elapsed, pre_shares, pre_ether,
                        post_shares, post_ether, shares, from_=caller,
                    )
                assert ex.value == TokenRateNotifier.ErrorNotAuthorizedRebaseCaller()
                return "unauthorized"

        tx = self.notifier.handlePostTokenRebase(
            report_ts, time_elapsed, pre_shares, pre_ether,
            post_shares, post_ether, shares, from_=self.rate_provider,
        )

        # The legacy no-args observer is always notified via the parameterless pushTokenRate(); it
        # never reverts, so no PushTokenRateFailed is emitted on this path.
        self.noargs_push_count += 1
        assert not any(isinstance(e, TokenRateNotifier.PushTokenRateFailed) for e in tx.events)

        status = self._mirror_source_push(source, report_ts, shares, tx)
        logger.info(f"notifier rebase report_ts={report_ts} shares={shares} -> {status}")

    @flow()
    def flow_zero_fee_split(self) -> str | None:
        # Cover StakingRevenueSource.pushTokenRate's `totalFee == 0` early-return: the
        # replay watermark advances but no revenue accrues. The real mainnet StakingRouter always
        # reports a non-zero fee split, so inside a snapshot point the notifier source's (stub) locator
        # at a 0/0-fee StakingRouter stub and drive a fresh rebase with non-zero minted shares.
        with chain.snapshot_and_revert():
            self.notifier_locator.setStakingRouter(self.zero_fee_router.address, from_=self.admin)
            last = self.last_report_ts[self.notifier_source.address]
            report_ts = last + 1 + random_int(0, 1000)
            tx = self.notifier.handlePostTokenRebase(
                report_ts, 0, 0, 0, 0, 0, random_int(1, 10**24), from_=self.rate_provider
            )
            # Non-zero shares but a zero fee split -> the source records no revenue (no event), and the
            # notifier still completes without a PushTokenRateFailed (pushTokenRate returns, not reverts).
            assert not any(
                isinstance(e, StakingRevenueSource.RevenueAccumulatedInStEth) for e in tx.events
            )
            assert not any(isinstance(e, TokenRateNotifier.PushTokenRateFailed) for e in tx.events)
            # The replay watermark still advanced past the report timestamp.
            assert self.notifier_source.lastReportTimestamp() == report_ts

    @flow()
    def flow_notifier_admin(self) -> str | None:
        # Observer-registry management and failure handling. Destructive checks run inside a snapshot
        # so the transient observer set / source accrual roll back, leaving the two permanent
        # observers (and their mirrored state) untouched.
        r = random.random()

        # Unauthorized observer management (onlyOwner == admin).
        if r < 0.12:
            caller = random_account()
            if caller == self.admin:
                return "owner is caller"
            with may_revert() as ex:
                self.notifier.addObserver(
                    self.reverting_observer.address, TokenRateNotifier.ObserverKind.NoArgs, from_=caller
                )
            assert ex.value == Error("Ownable: caller is not the owner")
            with may_revert() as ex:
                self.notifier.removeObserver(self.noargs_observer.address, from_=caller)
            assert ex.value == Error("Ownable: caller is not the owner")
            return "unauthorized owner"

        # Zero-address observer rejected.
        if r < 0.24:
            with may_revert() as ex:
                self.notifier.addObserver(
                    Address(0), TokenRateNotifier.ObserverKind.NoArgs, from_=self.admin
                )
            assert ex.value == TokenRateNotifier.ErrorZeroAddressObserver()
            return "zero observer"

        # A contract advertising neither pusher flavor is rejected (the executor implements ERC-165
        # but neither ITokenRatePusher nor ITokenRatePusherWithArgs).
        if r < 0.38:
            with may_revert() as ex:
                self.notifier.addObserver(
                    self.executor.address, TokenRateNotifier.ObserverKind.NoArgs, from_=self.admin
                )
            assert ex.value == TokenRateNotifier.ErrorBadObserverInterface()
            return "bad interface"

        # Duplicate registration rejected (the WithArgs source is permanently registered).
        if r < 0.52:
            with may_revert() as ex:
                self.notifier.addObserver(
                    self.notifier_source.address, TokenRateNotifier.ObserverKind.WithArgs, from_=self.admin
                )
            assert ex.value == TokenRateNotifier.ErrorAddExistedObserver()
            return "duplicate"

        # Removing an unregistered observer reverts.
        if r < 0.64:
            with may_revert() as ex:
                self.notifier.removeObserver(self.reverting_observer.address, from_=self.admin)
            assert ex.value == TokenRateNotifier.ErrorNoObserverToRemove()
            return "remove missing"

        # Failure handling: a reverting observer either surfaces PushTokenRateFailed (non-empty revert
        # data) without blocking the call, or aborts the whole call with
        # ErrorTokenRateNotifierRevertedWithNoData (empty revert data, treated as out-of-gas).
        if r < 0.82:
            with chain.snapshot_and_revert():
                empty = random.random() < 0.5
                self.reverting_observer.setEmptyRevert(empty, from_=self.admin)
                self.notifier.addObserver(
                    self.reverting_observer.address, TokenRateNotifier.ObserverKind.NoArgs, from_=self.admin
                )
                report_ts = self.last_report_ts[self.notifier_source.address] + 1 + random_int(0, 100)
                with may_revert() as ex:
                    tx = self.notifier.handlePostTokenRebase(
                        report_ts, 0, 0, 0, 0, 0, random_int(1, 10**24), from_=self.rate_provider
                    )
                if empty:
                    assert ex.value == TokenRateNotifier.ErrorTokenRateNotifierRevertedWithNoData()
                    return "empty revert aborts"
                assert ex.value is None
                assert (
                    TokenRateNotifier.PushTokenRateFailed(
                        observer=self.reverting_observer.address,
                        lowLevelRevertData=bytes(RevertingObserverStub.ObserverPushFailed.selector),
                    )
                    in tx.events
                )
            return

        # Cap: filling to MAX_OBSERVERS_COUNT makes the next addObserver revert. Rare (heavy: deploys
        # many stubs) and snapshot-isolated.
        if r >= 0.97:
            with chain.snapshot_and_revert():
                for _ in range(MAX_OBSERVERS_COUNT - self.notifier_observer_count):
                    stub = NoArgsObserverStub.deploy(from_=self.admin)
                    self.notifier.addObserver(
                        stub.address, TokenRateNotifier.ObserverKind.NoArgs, from_=self.admin
                    )
                extra = NoArgsObserverStub.deploy(from_=self.admin)
                with may_revert() as ex:
                    self.notifier.addObserver(
                        extra.address, TokenRateNotifier.ObserverKind.NoArgs, from_=self.admin
                    )
                assert ex.value == TokenRateNotifier.ErrorMaxObserversCountExceeded()
            return "observer cap"

        # Swap-pop removal: add a temp observer, remove a permanent one, assert the events. The
        # snapshot restores the permanent two-observer set afterwards.
        with chain.snapshot_and_revert():
            add = self.notifier.addObserver(
                self.reverting_observer.address, TokenRateNotifier.ObserverKind.NoArgs, from_=self.admin
            )
            assert (
                TokenRateNotifier.ObserverAdded(
                    observer=self.reverting_observer.address, kind=TokenRateNotifier.ObserverKind.NoArgs
                )
                in add.events
            )
            rm = self.notifier.removeObserver(self.noargs_observer.address, from_=self.admin)
            assert (
                TokenRateNotifier.ObserverRemoved(
                    observer=self.noargs_observer.address, kind=TokenRateNotifier.ObserverKind.NoArgs
                )
                in rm.events
            )

    @flow()
    def flow_activate_again(self) -> str | None:
        # Activation is one-shot: a second activate() reverts AlreadyActivated, and a non-admin
        # caller is rejected by access control before reaching that check.
        if random.random() < 0.4:
            caller = random_account()
            if caller != self.admin:
                with may_revert() as ex:
                    self.allocator.activate(from_=caller)
                assert ex.value == self._access_control_error(
                    caller, bytes(self.allocator.DEFAULT_ADMIN_ROLE())
                )
                return "unauthorized activate"
        with may_revert() as ex:
            self.allocator.activate(from_=self.admin)
        assert ex.value == BuybackAllocator.AlreadyActivated()
        return "already activated"

    # ------------------------------------------------------------ HIGH: faucet

    @flow()
    def flow_allocate(self) -> str | None:
        return self._run_allocate(random_account())

    @flow()
    def flow_allocate_balance_clamp(self) -> str | None:
        # Deterministically exercise _spendable's balance clamp (step C/D) by draining
        # the allocator's stETH to a level STRICTLY BELOW the predicted post-cap spend right before a
        # release. The clamp then binds for sure, yielding either an Eligible "balance-bound" release
        # (spendStEth == balance, spendUSD restated to it) or — when the drained balance is dust — an
        # AllocationBelowMin skip. To make the clamp reachable we first preview the checkpoint + caps
        # from the mirror (the same math _spendable applies): if the post-checkpoint budget is zero, the
        # price is unusable/below floor, the caps leave nothing, or the pre-cap spend is already below
        # minSpendPerCall, the balance clamp can't bind, so we just run an ordinary (fully-asserted)
        # allocate. The drain uses the real MANAGER_ROLE recoverERC20 path and is mirrored exactly, and
        # _run_allocate re-predicts from the ACTUAL post-tx state so the assertion is exact regardless of
        # any preview drift. Persisted (not snapshot-isolated): flow_fund_allocator refills the pot.
        now = chain.blocks["latest"].timestamp
        total_rev = sum(self.cumulative_usd[s.address] for s in self.revenue_sources)
        reserve = self._expected_reserve(now)
        delta = _trunc_div(
            (total_rev - self.last_total_revenue_usd - reserve) * self.surplus_share_bp,
            MAX_BASIS_POINTS,
        )
        available = max(self.budget_usd + delta, 0)
        price = self._try_steth_price()
        bal = self._steth_balance(self.allocator)

        # Cases where the balance clamp cannot bind: defer to a plain allocate (still fully asserted).
        if available == 0 or price is None or price < self.min_steth_price or bal == 0:
            return self._run_allocate(random_account())
        yearly_unspent = self._window_unspent(now, self.yearly_cap, self.yearly_end_ts, self.yearly_spent)
        daily_unspent = self._window_unspent(now, self.daily_cap, self.daily_end_ts, self.daily_spent)
        spend_usd_precap = min(available, yearly_unspent, daily_unspent)
        spend_steth_precap = spend_usd_precap * self.price_unit // price
        # WindowCapReached or sub-min even before the balance clamp -> clamp is moot; plain allocate.
        if spend_usd_precap < self.min_spend_per_call or spend_steth_precap == 0:
            return self._run_allocate(random_account())

        # Choose how much stETH to leave so the balance is the binding constraint.
        #  - balance-bound Eligible: keep in [min_keep, spend_steth_precap - 1] (restated USD >= minSpend)
        #  - AllocationBelowMin:     keep in [0, min_keep - 1]                  (restated USD <  minSpend)
        min_keep = -(-(self.min_spend_per_call * self.price_unit) // price)  # ceil
        hi = spend_steth_precap - 1
        if random.random() < 0.7:
            lo = min(min_keep, hi)
            keep = random_int(lo, hi)            # target Eligible balance-bound
        else:
            keep = random_int(0, min(max(min_keep - 1, 0), hi))  # target AllocationBelowMin
        keep = min(keep, bal)

        drain = bal - keep
        if drain > 0:
            tx = self.allocator.recoverERC20(ST_ETH.address, drain, from_=self.admin)
            assert BuybackAllocator.ERC20Recovered(token=ST_ETH.address, amount=drain) in tx.events
            moved = self.lido.getSharesByPooledEth(drain)
            self.steth_shares[self.allocator.address] -= moved
            self.steth_shares[self.treasury.address] += moved
        return self._run_allocate(random_account())

    @flow()
    def flow_allocate_budget_bound(self) -> str | None:
        # Force the "released: budget-bound" outcome AND exercise the UNCAPPED release path (a
        # single allocate spending the ENTIRE available budget at once, which the realistic-cap flows
        # never reach because the daily/yearly caps clamp first). Snapshot-isolated: raise both spend
        # caps far above any possible budget so neither binds, then allocate. With the caps
        # non-binding, the spend is bounded only by the available budget (-> budget-bound) or, for a
        # budget exceeding the whole stETH pot's value, by the balance (-> balance-bound). The
        # checkpoint + spendable prediction are mirrored EXACTLY with the temporary caps; the mirror is
        # NOT advanced (the allocate, its checkpoint, the window rolls, and the caps all roll back with
        # the snapshot; only the mirror cap override is restored afterwards).
        # Keep the pot well-funded (persisted, mirrored) so a moderate budget releases the WHOLE budget
        # (-> budget-bound) instead of clamping to a drained balance; a budget worth more than the pot
        # still legitimately clamps to the balance (-> balance-bound). Refills only when low so the
        # transfer is occasional.
        if self._steth_balance(self.allocator) < 10_000 * E18:
            amt = random_int(10_000 * E18, 50_000 * E18)
            ST_ETH.transfer(self.allocator, amt, from_=STETH_WHALE)
            self.steth_shares[self.allocator.address] += self.lido.getSharesByPooledEth(amt)

        saved_daily, saved_yearly = self.daily_cap, self.yearly_cap
        # A non-binding ceiling: available <= total registered revenue (the budget is a share of
        # revenue net of reserves/spending), so 2x that plus the window's spent plus a 1e30 floor is
        # provably > available + spent, yet still fits uint128. The cap setters do NOT checkpoint, so
        # the budget is unchanged when allocate() runs its (first) checkpoint.
        total_rev_now = sum(self.cumulative_usd[s.address] for s in self.revenue_sources)
        # 2**127 ceiling keeps it inside the uint128 cap fields no matter how large revenue grows; in
        # practice 2*revenue + spent + 1e30 is many orders of magnitude below that.
        huge = min(2 * total_rev_now + max(self.daily_spent, self.yearly_spent) + 10**30, 2**127)

        with chain.snapshot_and_revert():
            # yearly first (daily must stay <= yearly); both are far above min_spend.
            self.allocator.setYearlyCapUSD(huge, from_=self.admin)
            self.allocator.setDailyCapUSD(huge, from_=self.admin)
            self.daily_cap = huge
            self.yearly_cap = huge

            caller = random_account()
            tx = self.allocator.allocate(from_=caller)
            now = tx.block.timestamp

            # Checkpoint preview (cap-independent), asserted against the on-chain Checkpoint event.
            total_rev = sum(self.cumulative_usd[s.address] for s in self.revenue_sources)
            reserve = self._expected_reserve(now)
            delta = _trunc_div(
                (total_rev - self.last_total_revenue_usd - reserve) * self.surplus_share_bp,
                MAX_BASIS_POINTS,
            )
            new_budget = self.budget_usd + delta
            new_anchor = (now // ONE_DAY) * ONE_DAY + ONE_DAY
            assert (
                BuybackAllocator.Checkpoint(
                    lastTotalRevenueUSD=total_rev, reserveUSD=reserve,
                    budgetDeltaUSD=delta, budgetUSD=new_budget,
                )
                in tx.events
            )
            assert BuybackAllocator.ReserveAnchored(anchorTS=new_anchor) in tx.events

            available = max(new_budget, 0)
            status, spend_usd, spend_steth, label = self._predict_spendable(now, available)

            if status != BuybackAllocator.AllocationStatus.Eligible:
                assert BuybackAllocator.AllocationSkipped(caller=caller.address, reason=status) in tx.events
                assert not any(isinstance(e, BuybackAllocator.Allocated) for e in tx.events)
                result = f"skip: {status.name}"
            else:
                # With non-binding caps the only Eligible clamp is the budget itself (or, for a budget
                # worth more than the whole stETH pot, the balance). A cap-bound label here would mean
                # `huge` was mis-sized.
                assert label in ("budget-bound", "balance-bound"), f"unexpected clamp label {label}"
                assert not any(isinstance(e, BuybackAllocator.AllocationSkipped) for e in tx.events)
                assert (
                    BuybackAllocator.Allocated(
                        triggeredBy=caller.address, executor=self.alloc_executor,
                        spendUSD=spend_usd, spendStEth=spend_steth,
                    )
                    in tx.events
                )
                # The release reaches the (unpaused) onStEthAllocated hook, which always emits this.
                assert any(isinstance(e, BuybackExecutor.AllocationProcessed) for e in tx.events)
                result = f"released: {label}"
        # The snapshot reverted the on-chain caps + checkpoint; restore the mirror cap override.
        self.daily_cap = saved_daily
        self.yearly_cap = saved_yearly
        return result

    def _run_allocate(self, caller: Account) -> str | None:
        tx = self.allocator.allocate(from_=caller)
        now = tx.block.timestamp

        total_rev, reserve, delta, new_budget = self._apply_checkpoint(now)
        self._assert_checkpoint_events(tx, total_rev, reserve, delta, new_budget)

        available = max(new_budget, 0)
        status, spend_usd, spend_steth, bound_label = self._predict_spendable(now, available)

        if status != BuybackAllocator.AllocationStatus.Eligible:
            assert BuybackAllocator.AllocationSkipped(caller=caller.address, reason=status) in tx.events
            assert not any(isinstance(e, BuybackAllocator.Allocated) for e in tx.events)
            # Surface the skip reason as a distinct, low-cardinality stat label so the skip
            # paths are separable from the actual release path in the flow stats.
            return f"skip: {status.name}"

        # --- Eligible release path ---
        # A release must NOT also emit AllocationSkipped (symmetric to the skip path's
        # `not any(Allocated)` guard, so a spurious skip emission on a real release is caught).
        assert not any(isinstance(e, BuybackAllocator.AllocationSkipped) for e in tx.events)
        # budget -= spendUSD, then roll the yearly then daily windows (contract order).
        self.budget_usd -= spend_usd
        self._roll_window_and_assert(tx, "yearly", ONE_YEAR, now, spend_usd)
        self._roll_window_and_assert(tx, "daily", ONE_DAY, now, spend_usd)

        # stETH is transferred allocator -> executor.
        self._steth_transfer(self.allocator, self.executor.address, spend_steth)
        assert (
            BuybackAllocator.Allocated(
                triggeredBy=caller.address,
                executor=self.alloc_executor,
                spendUSD=spend_usd,
                spendStEth=spend_steth,
            )
            in tx.events
        )

        # onStEthAllocated hook: first sweeps any expired tracked order (recovers its residual stETH
        # to the active Stonks), then forwards stETH to the active Stonks.
        self._maybe_sweep_order(now, tx, self.exec_stonks)
        _, forwarded = self._mirror_forward_to_stonks(tx)
        logger.info(
            f"allocate released ${spend_usd} ({spend_steth} stETH, {bound_label}), forwarded {forwarded}"
        )
        # A distinct "released" stat label (with the binding clamp) so the core buyback
        # faucet's release frequency is visible and separable from every skip reason.
        return f"released: {bound_label}"

    def _mirror_forward_to_stonks(self, tx) -> tuple[int, int]:
        """Mirror the forward step of BuybackExecutor.onStEthAllocated: compute free stETH (HALF in
        LP mode via _computeLpModeFreeStEth, ALL of the raw balance in treasury mode), forward it to
        the active Stonks when >= minAllowedOrderAmount (else forward nothing), and assert the
        AllocationProcessed event. The expired-order sweep must already be mirrored. Returns
        (freeStEth, forwarded)."""
        if self.exec_lp_mode:
            free_steth = self._compute_lp_free_steth()
            sell = free_steth // 2
        else:
            free_steth = self._steth_balance(self.executor)
            sell = free_steth
        if sell >= self.exec_min_order:
            forwarded = sell
            self._steth_transfer(self.executor, self.exec_stonks, sell)
        else:
            forwarded = 0
        assert (
            BuybackExecutor.AllocationProcessed(
                stonks=self.exec_stonks, freeStEth=free_steth, forwardedToStonks=forwarded
            )
            in tx.events
        )
        return free_steth, forwarded

    @flow()
    def flow_keeper_views(self) -> str | None:
        # Differentially test the keeper-facing VIEW/preview functions against the
        # independent model. scope.md: the system "will be operated primarily with an off-chain keeper
        # bot that will pool the existing view methods". A divergence between a preview and the action
        # it previews silently breaks the keeper, so each view is asserted EXACTLY against the model.
        # The two TIME-sensitive previews (spendable's reserve/window math, getPlacementStatus's
        # order-expiry decision) are invoked via request_type="tx" so block.timestamp is pinned to a
        # known value, removing every boundary ambiguity. The two time-insensitive previews are plain
        # views: they read the same pending-block pool/oracle state the model reads, so they agree
        # regardless of the absolute timestamp. All reads are non-mutating (the Python mirror is
        # untouched), and a view executed as a tx changes no on-chain state either (it is `view`).

        # --- spendable(): a release must reproduce this result (math.md §2, NatSpec). Pin the
        #     timestamp via tx, preview the checkpoint at it (the same budget math _spendable applies),
        #     then assert against _predict_spendable — the very model _run_allocate validates
        #     allocate() against, so spendable() and allocate() reproduce each other transitively. ---
        sp_tx = self.allocator.spendable(request_type="tx", from_=random_account())
        now_v = sp_tx.block.timestamp
        total_rev = sum(self.cumulative_usd[s.address] for s in self.revenue_sources)
        reserve = self._expected_reserve(now_v)
        delta = _trunc_div(
            (total_rev - self.last_total_revenue_usd - reserve) * self.surplus_share_bp,
            MAX_BASIS_POINTS,
        )
        available = max(self.budget_usd + delta, 0)
        exp_status, exp_usd, exp_steth, _ = self._predict_spendable(now_v, available)
        r_status, r_usd, r_steth = sp_tx.return_value
        assert r_status == exp_status, f"spendable status {r_status} != {exp_status}"
        assert r_usd == exp_usd, f"spendable USD {r_usd} != {exp_usd}"
        assert r_steth == exp_steth, f"spendable stEth {r_steth} != {exp_steth}"

        # --- getPlacementStatus(): placement preconditions + next sell sizing. Pinned via tx for the
        #     order-expiry decision. An expired tracked order is reported as activeOrder == 0 with its
        #     recoverable residual folded into sellAmount (mirrors placeOrder's pre-sweep), exactly as
        #     flow_place_order models it. ---
        ps_tx = self.executor.getPlacementStatus(request_type="tx", from_=random_account())
        now_p = ps_tx.block.timestamp
        order = self.last_order
        exp_active = Address(0)
        exp_active_valid_to = 0
        recoverable = 0
        if order != Address(0):
            if now_p <= self.last_order_valid_to:
                exp_active = order
                exp_active_valid_to = self.last_order_valid_to
            else:
                residual = self.lido.getPooledEthByShares(self.order_shares.get(order, 0))
                if residual >= MIN_ORDER_RESIDUAL_TO_RECOVER:
                    recoverable = residual
        stonks_balance = (
            self.lido.getPooledEthByShares(self.steth_shares[self.exec_stonks]) + recoverable
        )
        exp_sell = min(stonks_balance, self.exec_max_order)
        # estimatedBuyAmount is computed only when the minimum is met, and falls back to 0 on an
        # oracle revert. _main_estimate is the same out-of-scope-oracle mirror placeOrder uses.
        if exp_sell >= self.exec_min_order:
            est = self._main_estimate(exp_sell)
            exp_est_buy = est if est is not None else 0
        else:
            exp_est_buy = 0
        # The active Stonks is never left paused/killed between flows (invariant_stonks_not_paused),
        # and the executor is never left paused between flows; canPlace also needs activeOrder == 0.
        exp_can_place = exp_est_buy > 0 and not self.exec_paused and exp_active == Address(0)
        ps = ps_tx.return_value
        assert ps.sellAmount == exp_sell, f"placement sellAmount {ps.sellAmount} != {exp_sell}"
        assert ps.estimatedBuyAmount == exp_est_buy, (
            f"placement estimatedBuyAmount {ps.estimatedBuyAmount} != {exp_est_buy}"
        )
        assert ps.activeOrder == exp_active, f"placement activeOrder {ps.activeOrder} != {exp_active}"
        assert ps.activeOrderValidTo == exp_active_valid_to
        assert ps.isStonksCreationPaused is False
        assert ps.isStonksKilled is False
        assert ps.canPlace == exp_can_place, f"placement canPlace {ps.canPlace} != {exp_can_place}"

        # --- getAvailableLiquidity(): the uncapped balanced (ldo, stEth) pair, (0,0) on zero balance
        #     / unavailable oracle; NOT gated on LP mode or the min/max bounds. Time-insensitive. ---
        exp_av_ldo, exp_av_steth = self._predict_available_liquidity()
        av_ldo, av_steth = self.executor.getAvailableLiquidity()
        assert av_ldo == exp_av_ldo, f"getAvailableLiquidity ldo {av_ldo} != {exp_av_ldo}"
        assert av_steth == exp_av_steth, f"getAvailableLiquidity stEth {av_steth} != {exp_av_steth}"

        # --- canAddLiquidity(): true iff not paused AND the add-liquidity gate is Eligible. The model
        #     reads the same pending-block pool EMA the view does, so the at-rest assumption is moot. ---
        add_status = self._predict_add_liquidity()[0]
        exp_can = (not self.exec_paused) and add_status == BuybackExecutor.AddLiquidityStatus.Eligible
        assert self.executor.canAddLiquidity() == exp_can, (
            f"canAddLiquidity != {exp_can} (status={add_status}, paused={self.exec_paused})"
        )

    @flow()
    def flow_allocate_while_paused(self) -> str | None:
        # While the EMERGENCY_ROLE has the executor paused, allocate()'s tail hook
        # onStEthAllocated() (whenNotPaused) reverts — but only on the ELIGIBLE release path, where
        # the hook is actually reached. A "Pausable: paused" revert there rolls back the WHOLE
        # release (checkpoint, window rolls, stETH transfer): permissionless allocation is a liveness
        # casualty of an emergency pause. A SKIPPED allocation never reaches the hook, so it still
        # succeeds (only the checkpoint persists). Verify BOTH, inside a snapshot so the pause and any
        # persisted checkpoint roll back (the executor must stay unpaused for other flows;
        # invariant_executor_pause enforces it). Nothing here mutates the Python mirror.
        if self.exec_paused:
            return "already paused"
        with chain.snapshot_and_revert():
            self.executor.pause(from_=self.admin)
            caller = random_account()
            with may_revert() as ex:
                tx = self.allocator.allocate(from_=caller)
            # The (reverted or not) allocate is mined as the latest block; its timestamp drives the
            # checkpoint preview, mirroring flow_oracle_staleness.
            now = chain.blocks["latest"].timestamp
            total_rev = sum(self.cumulative_usd[s.address] for s in self.revenue_sources)
            reserve = self._expected_reserve(now)
            delta = _trunc_div(
                (total_rev - self.last_total_revenue_usd - reserve) * self.surplus_share_bp,
                MAX_BASIS_POINTS,
            )
            available = max(self.budget_usd + delta, 0)
            status, _, _, _ = self._predict_spendable(now, available)

            if status == BuybackAllocator.AllocationStatus.Eligible:
                # The release reaches the paused onStEthAllocated hook and the whole tx reverts.
                assert ex.value == Error("Pausable: paused")
                return "eligible allocate reverts while paused"
            # A skip returns before the hook, so the pause is irrelevant: it still succeeds and emits
            # AllocationSkipped (the checkpoint persisted on-chain, but the snapshot discards it).
            assert ex.value is None
            assert BuybackAllocator.AllocationSkipped(caller=caller.address, reason=status) in tx.events
            assert not any(isinstance(e, BuybackAllocator.Allocated) for e in tx.events)

    @flow()
    def flow_fund_allocator(self) -> None:
        # Top up the allocator's stETH so the release path stays reachable over long runs.
        amount = random_int(E18, 5_000 * E18)
        ST_ETH.transfer(self.allocator, amount, from_=STETH_WHALE)
        self.steth_shares[self.allocator.address] += self.lido.getSharesByPooledEth(amount)

    @flow()
    def flow_fund_executor(self) -> None:
        # Give the executor LDO (from the DAO agent) and/or stETH so LP-mode reservation math and
        # addLiquidity have both sides available. Funding BOTH sides ~40% of the time keeps the
        # addLiquidity Eligible deposit path reachable (it needs LDO and stETH simultaneously); the
        # rest funds a single side to still exercise the one-sided reservation / zero-balance branches.
        r = random.random()
        fund_ldo = r < 0.7        # LDO on [0, 0.7)
        fund_steth = r >= 0.3     # stETH on [0.3, 1.0) -> both on [0.3, 0.7)
        if fund_ldo:
            amount = random_int(E18, 10_000 * E18)
            LDO.transfer(self.executor, amount, from_=AGENT)
            self.balances[LDO.address][self.executor.address] += amount
        if fund_steth:
            amount = random_int(E18, 1_000 * E18)
            ST_ETH.transfer(self.executor, amount, from_=STETH_WHALE)
            self.steth_shares[self.executor.address] += self.lido.getSharesByPooledEth(amount)

    @flow()
    def flow_set_stonks_mode(self) -> str | None:
        r = random.random()

        # Zero address is rejected.
        if r < 0.2:
            with may_revert() as ex:
                self.executor.setStonks(Address(0), from_=self.admin)
            assert ex.value == BuybackExecutor.InvalidStonksAddress()
            return "zero address"

        # Setting the current Stonks is a no-op early-return (no event, no state change).
        if r < 0.35:
            tx = self.executor.setStonks(self.exec_stonks, from_=self.admin)
            assert not any(
                isinstance(e, BuybackExecutor.StonksAndOperatingModeSet) for e in tx.events
            )
            return

        # Switch to the other operating mode.
        if self.exec_stonks == self.treasury_stonks.address:
            target, new_lp = self.lp_stonks.address, True
        else:
            target, new_lp = self.treasury_stonks.address, False
        prev_stonks, prev_lp = self.exec_stonks, self.exec_lp_mode

        tx = self.executor.setStonks(target, from_=self.admin)
        now = chain.blocks["latest"].timestamp

        # Mode/stonks/order-duration are updated; both Stonks share the same order duration.
        self.exec_stonks = target
        self.exec_lp_mode = new_lp
        self.exec_order_duration = STONKS_ORDER_DURATION

        # An expired tracked order is swept first (residual returns to its creating = PREVIOUS Stonks);
        # a still-live order is abandoned (OrderAbandoned) and the pointer reset either way.
        self._maybe_sweep_order(now, tx, prev_stonks)
        if self.last_order != Address(0):
            assert (
                BuybackExecutor.OrderAbandoned(
                    order=self.last_order, validTo=self.last_order_valid_to
                )
                in tx.events
            )
            self.last_order = Address(0)
            self.last_order_valid_to = 0

        # _setStonks then recovers the PREVIOUS Stonks' LOOSE stETH -- including the
        # residual the sweep just returned to it -- to the Stonks AGENT (the untracked Lido DAO agent)
        # via recoverERC20, emitting PreviousStonksStEthRecovered. It fires when the balance clears
        # MIN_ORDER_RESIDUAL_TO_RECOVER and the executor is still the previous Stonks' manager (always
        # true here: the fuzzer only ever toggles between the two executor-managed Stonks, and no flow
        # reassigns their manager). That stETH leaves the tracked account set, so the previous Stonks'
        # shares must drop to zero.
        prev_loose = self.lido.getPooledEthByShares(self.steth_shares[prev_stonks])
        if prev_loose >= MIN_ORDER_RESIDUAL_TO_RECOVER:
            recovered = [
                e
                for e in tx.events
                if isinstance(e, BuybackExecutor.PreviousStonksStEthRecovered)
                and e.previousStonks == prev_stonks
            ]
            assert len(recovered) == 1
            # Exact up to <=1 wei of stETH share round-trip rounding in the mirrored residual sweep.
            assert abs(recovered[0].stEthAmount - prev_loose) < 100
            # The contract recovers the previous Stonks' FULL stETH balance; mirror the exact share
            # movement (getSharesByPooledEth of that amount) so any <=1 wei share-rounding dust left
            # behind matches on-chain, rather than force-zeroing.
            self.steth_shares[prev_stonks] -= self.lido.getSharesByPooledEth(prev_loose)
        else:
            assert not any(
                isinstance(e, BuybackExecutor.PreviousStonksStEthRecovered) for e in tx.events
            )

        assert (
            BuybackExecutor.StonksAndOperatingModeSet(
                previousStonks=prev_stonks,
                newStonks=target,
                previousLpModeEnabled=prev_lp,
                newLpModeEnabled=new_lp,
            )
            in tx.events
        )
        logger.info(f"switched to {'LP' if new_lp else 'treasury'} mode (stonks {target})")

    @flow()
    def flow_stonks_pause_forwarding(self) -> str | None:
        # EMERGENCY_ROLE-gated forwarding of pause/unpause to the ACTIVE Stonks (the executor is its
        # manager, so it is authorized on the Stonks side). Fully self-contained: every pause is
        # undone before returning, so the active Stonks is always left fully unpaused
        # (flow_place_order / flow_validate_order depend on that; invariant_stonks_not_paused enforces it).

        # Unauthorized caller: no EMERGENCY_ROLE on the executor.
        if random.random() < 0.2:
            caller = random_account()
            if caller != self.admin:
                with may_revert() as ex:
                    self.executor.pauseStonksCreation(from_=caller)
                assert ex.value == self._access_control_error(caller, self.emergency_role)
                with may_revert() as ex:
                    self.executor.unpauseStonksCreation(from_=caller)
                assert ex.value == self._access_control_error(caller, self.emergency_role)
                with may_revert() as ex:
                    self.executor.pauseStonksSignatures(from_=caller)
                assert ex.value == self._access_control_error(caller, self.emergency_role)
                with may_revert() as ex:
                    self.executor.unpauseStonksSignatures(from_=caller)
                assert ex.value == self._access_control_error(caller, self.emergency_role)
                return "unauthorized"

        # Creation pause/unpause. The double-pause / double-unpause reverts prove the forwarded state
        # actually took effect (Pausable strings bubble up through the executor unchanged).
        self.executor.pauseStonksCreation(from_=self.admin)
        with may_revert() as ex:
            self.executor.pauseStonksCreation(from_=self.admin)
        assert ex.value == Error("Pausable: paused")
        self.executor.unpauseStonksCreation(from_=self.admin)
        with may_revert() as ex:
            self.executor.unpauseStonksCreation(from_=self.admin)
        assert ex.value == Error("Pausable: not paused")

        # Signature pause/unpause is idempotent (a repeat call returns without revert). Prove the
        # pause took effect cross-contract: a live tracked order's isValidSignature (correct hash,
        # not expired, not cancelled) reverts SignaturesGloballyPaused before any oracle read.
        self.executor.pauseStonksSignatures(from_=self.admin)
        self.executor.pauseStonksSignatures(from_=self.admin)  # idempotent: no revert, no change
        # Re-read the timestamp here: the txs above mined several blocks since the flow started, so
        # use the current latest (+1 margin for a pending-block eth_call) to confirm the order is live.
        now = chain.blocks["latest"].timestamp
        if self.last_order != Address(0) and now + 1 < self.last_order_valid_to:
            with may_revert() as ex:
                Order(self.last_order).isValidSignature(self.order_hashes[self.last_order], b"")
            assert ex.value == Order.SignaturesGloballyPaused()
        self.executor.unpauseStonksSignatures(from_=self.admin)
        self.executor.unpauseStonksSignatures(from_=self.admin)  # idempotent

    @flow()
    def flow_set_stonks_validation(self) -> str | None:
        # setStonks validation reverts via purpose-built bad Stonks. Each reverts
        # before any state write, so the active Stonks / operating mode is unaffected.
        which = random_int(0, 2)
        if which == 0:
            with may_revert() as ex:
                self.executor.setStonks(self.bad_stonks_receiver.address, from_=self.admin)
            assert ex.value == BuybackExecutor.InvalidStonksReceiver(
                stonks=self.bad_stonks_receiver.address, receiver=AGENT.address
            )
            return "bad receiver"
        if which == 1:
            with may_revert() as ex:
                self.executor.setStonks(self.bad_stonks_pair.address, from_=self.admin)
            assert ex.value == BuybackExecutor.InvalidStonksTokenPair(
                tokenFrom=LDO.address, tokenTo=ST_ETH.address
            )
            return "bad token pair"
        with may_revert() as ex:
            self.executor.setStonks(self.bad_stonks_manager.address, from_=self.admin)
        assert ex.value == BuybackExecutor.InvalidStonksManager(manager=self.admin.address)
        return "bad manager"

    @flow()
    def flow_deploy_stonks(self) -> str | None:
        # Fuzz the in-scope StonksFactory.deployStonks entrypoint and assert the full StonksDeployed
        # event, including the NEST-added `receiver` field (extended for off-chain indexing).
        # The deployed Stonks is not wired into the executor; this validates the factory deploy + the
        # event + receiver propagation. The Stonks constructor resolves receiver==address(0) to AGENT
        # (non-NEST default), while any non-zero receiver is stored verbatim.
        receiver = random.choice(
            [self.treasury.address, self.executor.address, AGENT.address, self.admin.address,
             Address(0)]
        )
        manager = random_account().address
        duration = random_int(60, 86400)
        margin = random_int(0, 1000)
        price_tol = random_int(0, 1000)
        max_improve = random.choice([0, random_int(1, 1000), MAX_UINT256])
        partial = random.random() < 0.5

        tx = self.stonks_factory.deployStonks(
            manager, ST_ETH.address, LDO.address, self.amount_converter,
            duration, margin, price_tol, max_improve, partial, receiver, from_=self.admin,
        )
        new_stonks = tx.return_value
        assert (
            StonksFactory.StonksDeployed(
                stonksAddress=new_stonks,
                agent=AGENT.address,
                admin=self.admin.address,
                manager=manager,
                tokenFrom=ST_ETH.address,
                tokenTo=LDO.address,
                amountConverter=self.amount_converter,
                order=self.stonks_order_sample,
                orderDurationInSeconds=duration,
                marginInBasisPoints=margin,
                priceToleranceInBasisPoints=price_tol,
                maxImprovementInBasisPoints=max_improve,
                allowPartialFill=partial,
                receiver=receiver,
            )
            in tx.events
        )
        # The StonksDeployed event echoes the RAW receiver argument (off-chain indexing), so it cannot
        # catch a faulty default resolution. Verify the resolved immutable directly: address(0) must
        # become AGENT, every other value must be stored verbatim.
        expected_receiver = AGENT.address if receiver == Address(0) else receiver
        assert IStonks(new_stonks).RECEIVER() == expected_receiver
        logger.info(f"deployStonks receiver={receiver} -> {new_stonks} (RECEIVER={expected_receiver})")

    @flow()
    def flow_constructor_validation(self) -> str | None:
        # Verify every constructor guard ladder of the in-scope contracts by attempting a
        # deployment that fails exactly one validation and asserting the exact revert. Each case keeps
        # all OTHER parameters valid, so the asserted error is unambiguous given the constructors'
        # fixed check order (AssetRecovererACL admin/treasury -> executor immutables -> max-before-min
        # paired setters -> revenue sources). A reverting deploy creates no contract and touches no
        # tracked state. BE = executor, BA = allocator, ACL = shared AssetRecovererACL base.
        BE, BA, ACL = BuybackExecutor, BuybackAllocator, AssetRecovererACL
        MAX_DIV = MAX_POOL_DIVERGENCE_TOLERANCE_BPS
        MAX_TVL = MAX_POOL_BOOTSTRAP_MIN_TVL_USD

        exec_cases = [
            # AssetRecovererACL guards (run first, before any executor-specific checks).
            ("exec: admin zero", self._exec_params(admin=Address(0)), ACL.InvalidAdminAddress()),
            ("exec: treasury zero", self._exec_params(treasury=Address(0)), ACL.InvalidTreasuryAddress()),
            # Address guards in declaration order.
            ("wstEth zero", self._exec_params(wstEth=Address(0)), BE.InvalidWstEthAddress()),
            ("ldo zero", self._exec_params(ldo=Address(0)), BE.InvalidLdoAddress()),
            ("exec: oracle zero", self._exec_params(oracleRouter=Address(0)), BE.InvalidOracleRouterAddress()),
            ("pool zero", self._exec_params(curvePoolAndToken=Address(0)), BE.InvalidCurvePoolAndTokenAddress()),
            # Coins mismatch: a wstEth != the pool's coin1 (LDO != WST_ETH) trips the pair check, which
            # reports the pool's own (coin0, coin1) = (LDO, WST_ETH).
            ("wrong coins", self._exec_params(wstEth=LDO.address),
             BE.InvalidCurvePool(coin0=LDO.address, coin1=WST_ETH.address)),
            # Correct coins but a zero price_oracle (stub) -> TwocryptoNG signature probe fails.
            ("zero price oracle", self._exec_params(curvePoolAndToken=self.ctor_pool_price_zero.address),
             BE.InvalidCurvePoolPriceOracle()),
            # Correct coins + valid price, but the wstETH double resolves stETH() to zero.
            ("zero steth", self._exec_params(
                wstEth=self.ctor_wsteth_zero_steth.address,
                curvePoolAndToken=self.ctor_pool_for_steth.address,
            ), BE.InvalidStEthAddress()),
            # Bps / amount / deposit / TVL bound setters (max validated before min in the constructor).
            ("div tol zero", self._exec_params(poolPriceDivergenceToleranceBps=0),
             BE.InvalidPoolPriceDivergenceTolerance(poolPriceDivergenceToleranceBps=0)),
            ("div tol too high", self._exec_params(poolPriceDivergenceToleranceBps=MAX_DIV + 1),
             BE.InvalidPoolPriceDivergenceTolerance(poolPriceDivergenceToleranceBps=MAX_DIV + 1)),
            ("max order zero", self._exec_params(maxAllowedOrderAmount=0),
             BE.InvalidOrderAmountLimits(minAllowedOrderAmount=0, maxAllowedOrderAmount=0)),
            ("min>=max order", self._exec_params(minAllowedOrderAmount=MAX_ALLOWED_ORDER_AMOUNT),
             BE.InvalidOrderAmountLimits(
                 minAllowedOrderAmount=MAX_ALLOWED_ORDER_AMOUNT, maxAllowedOrderAmount=MAX_ALLOWED_ORDER_AMOUNT)),
            ("max deposit zero", self._exec_params(maxDepositValueUsd=0),
             BE.InvalidDepositValueLimits(minDepositValueUsd=0, maxDepositValueUsd=0)),
            ("min>=max deposit", self._exec_params(minDepositValueUsd=MAX_DEPOSIT_VALUE_USD),
             BE.InvalidDepositValueLimits(
                 minDepositValueUsd=MAX_DEPOSIT_VALUE_USD, maxDepositValueUsd=MAX_DEPOSIT_VALUE_USD)),
            ("bootstrap zero", self._exec_params(poolBootstrapMinTvlUsd=0),
             BE.InvalidPoolBootstrapMinTvlUsd(poolBootstrapMinTvlUsd=0)),
            ("bootstrap too high", self._exec_params(poolBootstrapMinTvlUsd=MAX_TVL + 1),
             BE.InvalidPoolBootstrapMinTvlUsd(poolBootstrapMinTvlUsd=MAX_TVL + 1)),
        ]

        alloc_cases = [
            ("alloc: admin zero", self._alloc_params(admin=Address(0)), ACL.InvalidAdminAddress()),
            ("alloc: treasury zero", self._alloc_params(treasury=Address(0)), ACL.InvalidTreasuryAddress()),
            ("steth zero", self._alloc_params(stEth=Address(0)), BA.StEthZeroAddress()),
            ("alloc: oracle zero", self._alloc_params(oracleRouter=Address(0)), BA.OracleRouterZeroAddress()),
            ("executor zero", self._alloc_params(executor=Address(0)), BA.ExecutorZeroAddress()),
            # Caps/share/min-spend ordering (yearly set first, then daily, then min-spend, then share).
            ("yearly zero", self._alloc_params(yearlyCapUSD=0), BA.YearlyCapUSDZero()),
            ("daily zero", self._alloc_params(dailyCapUSD=0), BA.DailyCapUSDZero()),
            ("daily>yearly", self._alloc_params(dailyCapUSD=2 * YEARLY_CAP_USD), BA.DailyCapExceedsYearlyCap()),
            ("minspend zero", self._alloc_params(minSpendPerCallUSD=0), BA.MinSpendPerCallUSDZero()),
            ("minspend>daily", self._alloc_params(minSpendPerCallUSD=DAILY_CAP_USD + 1),
             BA.MinSpendPerCallExceedsDailyCap()),
            ("share zero", self._alloc_params(surplusShareBP=0), BA.SurplusShareBPInvalid()),
            ("share too high", self._alloc_params(surplusShareBP=MAX_BASIS_POINTS + 1), BA.SurplusShareBPInvalid()),
            # Revenue-source guards (run after all setters, in the registration loop). Beyond the
            # zero / unsupported entry guards, two array-shape guards: a duplicate entry
            # trips EnumerableSet.add()==false on the second occurrence, and a MAX+1-length array of
            # distinct valid sources trips the cap on the final entry (length>=MAX checked before add).
            ("source zero", self._alloc_params(revenueSources=[Address(0)]), BA.RevenueSourceZeroAddress()),
            ("source unsupported", self._alloc_params(revenueSources=[self.executor.address]),
             BA.RevenueSourceUnsupported(source=self.executor.address)),
            ("source duplicate", self._alloc_params(
                revenueSources=[self.all_sources[0].address, self.all_sources[0].address],
            ), BA.RevenueSourceAlreadyRegistered()),
            ("source limit", self._alloc_params(
                revenueSources=[s.address for s in self.ctor_limit_sources]
                + [self.ctor_limit_sources[0].address],
            ), BA.RevenueSourceLimitReached(maxSources=MAX_REVENUE_SOURCES)),
        ]

        which = random.random()
        if which < 0.5:
            label, params, expected = random.choice(exec_cases)
            with may_revert() as ex:
                BE.deploy(params, from_=self.admin)
        else:
            label, params, expected = random.choice(alloc_cases)
            with may_revert() as ex:
                BA.deploy(params, from_=self.admin)
        assert ex.value == expected, f"{label}: expected {expected}, got {ex.value}"
        return label

    @flow()
    def flow_access_control_matrix(self) -> str | None:
        # Unauthorized callers for every DEFAULT_ADMIN_ROLE-gated setter on both NEST contracts. The
        # onlyRole modifier runs before any argument validation, so dummy args never matter and no
        # state changes. (MANAGER/EMERGENCY/ALLOCATOR-gated functions are covered in their own flows.)
        caller = random_account()
        if caller == self.admin:
            return "caller is admin"
        targets = [
            lambda: self.executor.setStonks(self.treasury_stonks.address, from_=caller),
            lambda: self.executor.setPoolPriceDivergenceToleranceBps(100, from_=caller),
            lambda: self.executor.setMinAllowedOrderAmount(1, from_=caller),
            lambda: self.executor.setMaxAllowedOrderAmount(2, from_=caller),
            lambda: self.executor.setMinDepositValueUsd(1, from_=caller),
            lambda: self.executor.setMaxDepositValueUsd(2, from_=caller),
            lambda: self.executor.setPoolBootstrapMinTvlUsd(1, from_=caller),
            lambda: self.allocator.setSurplusShareBP(5000, from_=caller),
            lambda: self.allocator.setReserveDailyRateUSD(1, from_=caller),
            lambda: self.allocator.setDailyCapUSD(1, from_=caller),
            lambda: self.allocator.setYearlyCapUSD(1, from_=caller),
            lambda: self.allocator.setMinSpendPerCallUSD(1, from_=caller),
            lambda: self.allocator.setMinStEthPriceUSD(1, from_=caller),
            lambda: self.allocator.setExecutor(self.executor.address, from_=caller),
            lambda: self.allocator.addRevenueSource(self.notifier_source.address, from_=caller),
            lambda: self.allocator.removeRevenueSource(self.notifier_source.address, from_=caller),
        ]
        with may_revert() as ex:
            random.choice(targets)()
        assert ex.value == self._access_control_error(caller, self.default_admin_role)
        return "access control"

    @flow()
    def flow_place_order(self) -> str | None:
        # Permissionless: sells the Stonks stETH balance (built up by treasury-mode onStEthAllocated
        # forwarding) through a fresh Order, after sweeping any expired tracked order.
        #
        # The success path needs the active Stonks pre-funded with stETH (>= the minimum
        # order). In production that stETH arrives via onStEthAllocated forwarding; to exercise the
        # real placement + Order-construction logic far more often, top the active Stonks up directly
        # from the whale to the identical on-chain state that forwarding produces (mirrored exactly).
        # Only when no live order would block placement anyway, and only while the configured minimum
        # order is in a normal range (so the top-up stays a bounded stETH transfer).
        now_p = chain.blocks["pending"].timestamp
        no_live_order = self.last_order == Address(0) or now_p > self.last_order_valid_to
        if no_live_order and self.exec_min_order <= 100 * E18 and random.random() < 0.5:
            target_bal = self.exec_min_order + random_int(E18, 20 * E18)
            cur_bal = self.lido.getPooledEthByShares(self.steth_shares[self.exec_stonks])
            if cur_bal < target_bal:
                add = target_bal - cur_bal
                ST_ETH.transfer(self.exec_stonks, add, from_=STETH_WHALE)
                self.steth_shares[self.exec_stonks] += self.lido.getSharesByPooledEth(add)

        caller = random_account()
        with may_revert() as ex:
            tx = self.executor.placeOrder(from_=caller)
        # The tx (reverted or not) is mined as the latest block, so its timestamp drives the sweep.
        now = chain.blocks["latest"].timestamp

        # A tracked order is swept iff it has expired by `now`; a still-live one blocks placement.
        sweeps = self.last_order != Address(0) and now > self.last_order_valid_to
        live_blocks = self.last_order != Address(0) and now <= self.last_order_valid_to

        # Stonks stETH balance the sale draws from, after the (rolled-back-on-revert) sweep.
        stonks_shares_after = self.steth_shares[self.exec_stonks]
        if sweeps:
            residual = self.lido.getPooledEthByShares(self.order_shares.get(self.last_order, 0))
            if residual >= MIN_ORDER_RESIDUAL_TO_RECOVER:
                stonks_shares_after += self.lido.getSharesByPooledEth(residual)
        stonks_balance = self.lido.getPooledEthByShares(stonks_shares_after)
        sell_amount = min(stonks_balance, self.exec_max_order)

        if live_blocks:
            assert ex.value == BuybackExecutor.LiveOrderInPlace(
                order=self.last_order, validTo=self.last_order_valid_to
            )
            return "live order in place"
        if sell_amount < self.exec_min_order:
            assert ex.value == BuybackExecutor.InsufficientStonksBalance(
                balance=stonks_balance, minAllowedOrderAmount=self.exec_min_order
            )
            return "insufficient stonks balance"

        # Independent estimate from the OUT-OF-SCOPE oracle prices: the executor bakes
        # minBuyAmount = Stonks.estimateTradeOutput(sellAmount). Asserting OrderPlaced.minBuyAmount /
        # the order's buyAmount equal THIS self-computed value (not the contract's own re-quote)
        # makes the check a genuine differential test of estimateTradeOutput / getExpectedOut / margin.
        est = self._main_estimate(sell_amount)
        if est is None:
            # estimateTradeOutput reads the oracle directly; a stale feed makes placeOrder revert.
            assert ex.value is not None and isinstance(ex.value, _ORACLE_READ_ERRORS)
            return "oracle unavailable"

        # The executor stamps the order's validTo via SafeCast.toUint32(block.timestamp + duration),
        # the last step of placeOrder. Once the fuzzer's time-warps push that sum past uint32 (year
        # ~2106) the cast reverts, rolling back the whole placement (including the sweep). Not
        # reachable on mainnet before 2106.
        if now + self.exec_order_duration > MAX_UINT32:
            assert ex.value == Error("SafeCast: value doesn't fit in 32 bits")
            return "validTo uint32 overflow"

        assert ex.value is None
        assert est > 0
        # The sweep committed (its StaleOrderCleared / residual recovery is part of this tx). The
        # swept order was placed under the current active Stonks, so its residual returns there.
        self._maybe_sweep_order(now, tx, self.exec_stonks)
        new_order = tx.return_value
        # stETH Stonks -> new Order (sellAmount).
        moved = self.lido.getSharesByPooledEth(sell_amount)
        self.steth_shares[self.exec_stonks] -= moved
        self.order_shares[new_order] = self.order_shares.get(new_order, 0) + moved
        self.last_order = new_order
        self.last_order_valid_to = now + self.exec_order_duration
        assert (
            BuybackExecutor.OrderPlaced(order=new_order, sellAmount=sell_amount, minBuyAmount=est)
            in tx.events
        )

        # Verify the order params the Order baked in (NEST receiver propagation + sell/buy/validTo).
        # The Order reads its OWN stETH balance for the sell side, which can differ from `sell_amount`
        # by 1 wei of share rounding; `buyAmount` is max(estimateTradeOutput(orderBalance), est) == est
        # because est = estimateTradeOutput(sell_amount) >= estimateTradeOutput(orderBalance). Read via
        # the typed Order wrapper (decoded against the Order ABI) so it is robust to the minimal-proxy
        # clone address not being directly registered with Wake.
        order_balance = self.lido.getPooledEthByShares(moved)
        expected_receiver = self.executor.address if self.exec_lp_mode else self.treasury.address
        o_hash, o_from, o_to, o_sell, o_buy, o_valid, o_recv = Order(new_order).getOrderDetails()
        assert o_from == ST_ETH.address and o_to == LDO.address
        assert o_recv == expected_receiver
        assert o_sell == order_balance
        assert o_buy == est
        assert o_valid == self.last_order_valid_to
        # Reconstruct the FULL GPv2Order EIP-712 hash from the detail fields plus the baked constants
        # (kind == sell, both balances == erc20, appData == keccak('{}'), feeAmount == 0,
        # partiallyFillable == ALLOW_PARTIAL_FILL == False). A match proves those constants are
        # exactly as specified — without decoding the minimal-proxy clone's OrderCreated event.
        assert bytes(o_hash) == self._gpv2_order_hash(
            ST_ETH.address, LDO.address, expected_receiver, o_sell, o_buy, o_valid
        )
        self.order_hashes[new_order] = o_hash

        logger.info(f"placed order {new_order} selling {sell_amount} stETH, minBuy {est}")

    @flow()
    def flow_validate_order(self) -> str | None:
        # Exercise Order.isValidSignature (ERC1271 entry CoW uses to authorize a fill) on the live
        # tracked order. The wrong-hash guard is checked first and is fully deterministic. With a
        # correct hash the order returns the magic value (the executed price equals the baked limit
        # price up to dust, since the static fork's oracle does not move), reverts OrderExpired past
        # validTo, or bubbles up the oracle read error when the feed is stale. The improvement /
        # shortfall branches need an oracle price move the fork cannot produce.
        order_addr = self.last_order
        if order_addr == Address(0):
            return "no order"

        order = Order(order_addr)
        order_hash = self.order_hashes[order_addr]
        now = chain.blocks["latest"].timestamp

        # Wrong order hash reverts before the expiry/oracle checks, regardless of order state.
        wrong_hash = keccak256(order_hash)
        with may_revert() as ex:
            order.isValidSignature(wrong_hash, b"")
        assert ex.value == Order.InvalidOrderHash(expected=order_hash, actual=wrong_hash)

        # Exactly at validTo the expired/live decision hinges on whether the eth_call uses the latest
        # block timestamp or a +1 pending one, so skip the correct-hash assertion on that boundary.
        if now == self.last_order_valid_to:
            return "validity boundary"

        expired = now > self.last_order_valid_to
        order_balance = self.lido.getPooledEthByShares(self.order_shares.get(order_addr, 0))
        # The order's immutable baked sellAmount. The main executor's Stonks is non-partial, so
        # isValidSignature reverts InsufficientSellBalance the moment the order's live stETH balance
        # falls below it — reachable once flow_steth_rebase moves the rate after placement (a negative
        # rebase revalues the order's fixed shares below the baked sellAmount). This is checked BEFORE
        # the oracle quote, matching Order.isValidSignature (the balance guard at Order.sol:254 precedes
        # estimateTradeOutput at :268), so it must be asserted before the oracle-unavailable branch.
        # order_balance == the contract's balanceOf(order) exactly (invariant_token_balances), so the
        # comparison reproduces the contract's `availableBalance < sellAmount` bit-for-bit.
        baked_sell = Order(order_addr).getOrderDetails()[3]
        underfunded = not expired and order_balance < baked_sell
        # Independent (oracle-derived) estimate, not a re-quote of the in-scope contract;
        # used only to distinguish the oracle-unavailable branch from the valid-signature branch.
        est_now = None if (expired or underfunded) else self._main_estimate(order_balance)

        with may_revert() as ex:
            magic = order.isValidSignature(order_hash, b"")

        if expired:
            assert ex.value == Order.OrderExpired(validTo=self.last_order_valid_to)
            return "order expired"
        if underfunded:
            # Non-partial order revalued below its baked sellAmount (post-placement negative rebase):
            # reverts with NOTHING filled, before any oracle read.
            assert ex.value == Order.InsufficientSellBalance(required=baked_sell, available=order_balance)
            return "insufficient sell balance"
        if est_now is None:
            # The price re-quote inside isValidSignature reverts when the oracle feed is stale.
            assert ex.value is not None and isinstance(ex.value, _ORACLE_READ_ERRORS)
            return "oracle unavailable"
        assert ex.value is None
        assert magic == ERC1271_MAGIC_VALUE

    @flow()
    def flow_cancel_last_order(self) -> str | None:
        # BuybackExecutor.cancelLastOrder() — the EMERGENCY_ROLE emergency lever that cancels
        # the CURRENTLY tracked order (live OR expired), unlike the sweep which only clears an already
        # expired one and unlike setStonks which only abandons on a mode switch. It clears the tracking
        # slot (so a replacement can be placed immediately), emits LastOrderCancelled, then calls
        # order.emergencyCancelAndReturn(), which returns the order's FULL stETH balance to its creating
        # Stonks (== the active Stonks, since a tracked order never survives a mode switch) and revokes
        # the relayer allowance. Persisted (state-changing) success path; flow_place_order re-creates
        # orders afterwards.

        # Access control: the onlyRole(EMERGENCY_ROLE) check runs (after nonReentrant) BEFORE the
        # no-order check, so an unauthorized caller reverts with the AccessControl string regardless of
        # whether an order is tracked.
        if random.random() < 0.2:
            caller = random_account()
            if caller != self.admin:
                with may_revert() as ex:
                    self.executor.cancelLastOrder(from_=caller)
                assert ex.value == self._access_control_error(caller, self.emergency_role)
                return "unauthorized"

        # No tracked order -> NoTrackedOrder (the admin passes the role check first).
        if self.last_order == Address(0):
            with may_revert() as ex:
                self.executor.cancelLastOrder(from_=self.admin)
            assert ex.value == BuybackExecutor.NoTrackedOrder()
            return "no tracked order"

        order = self.last_order

        # ~30%: assert the NatSpec "Callable while paused" claim (cancelLastOrder has no whenNotPaused
        # guard, unlike placeOrder/addLiquidity/onStEthAllocated). Snapshot-isolated so the pause, the
        # on-chain cancel, and the tracked order all roll back — the Python mirror is untouched and the
        # real (persisted) success branch still has the order to cancel.
        if random.random() < 0.3:
            with chain.snapshot_and_revert():
                self.executor.pause(from_=self.admin)
                tx = self.executor.cancelLastOrder(from_=self.admin)
                assert BuybackExecutor.LastOrderCancelled(order=order) in tx.events
            return "cancelled while paused"

        # Persisted success path.
        order_steth_shares = self.order_shares.get(order, 0)
        tx = self.executor.cancelLastOrder(from_=self.admin)
        assert BuybackExecutor.LastOrderCancelled(order=order) in tx.events

        # emergencyCancelAndReturn returns the order's FULL stETH balance to the creating Stonks (no
        # dust threshold, unlike the >=10-wei expired-order sweep): mirror the exact share movement.
        # order_steth_shares == the order's on-chain shares (invariant_token_balances), so residual ==
        # the balanceOf the contract transfers and `moved` == the shares that actually leave.
        residual = self.lido.getPooledEthByShares(order_steth_shares)
        if residual > 0:
            moved = self.lido.getSharesByPooledEth(residual)
            self.order_shares[order] -= moved
            self.steth_shares[self.exec_stonks] += moved
        self.order_shares.pop(order, None)
        self.last_order = Address(0)
        self.last_order_valid_to = 0

        # The relayer allowance on the order's stETH was revoked (proves emergencyCancelAndReturn ran).
        assert ST_ETH.allowance(Account(order), COW_VAULT_RELAYER.address) == 0
        logger.info(f"cancelLastOrder {order} -> returned {residual} stETH to {self.exec_stonks}")
        return "cancelled"

    @flow()
    def flow_recover_token_from(self) -> str | None:
        # Order.recoverTokenFrom() — a PERMISSIONLESS, post-expiry rescue that returns the
        # order's full tokenFrom balance to its creating Stonks. In the NEST wiring it is only ever
        # reached transitively via BuybackExecutor._sweepExpiredOrder(), which can trip NEITHER of its
        # guards (it only sweeps already-expired orders whose balance is >= 10), so both revert
        # preconditions are otherwise dead. Exercise it DIRECTLY on the isolated iso-stonks order
        # machinery (tokenFrom == wstETH, non-rebasing -> exact balances), covering:
        #   (a) OrderNotExpired(validTo, now) when validTo >= now (order still live);
        #   (b) InvalidAmountToRecover(balance) when the expired order's balance is in [1, 9];
        #   (c) the permissionless success path (any caller, expired, balance >= 10) transferring the
        #       full balance to the creating Stonks.
        # Snapshot-isolated (placement + drain + time warp all roll back); no tracked-state change.
        variant = random.choice(
            [self.iso_stonks_strict, self.iso_stonks_capped, self.iso_stonks_uncapped]
            + [v for (v, _, _) in self.iso_partial_variants]
        )
        mode = random.choice(["not_expired", "dust", "success"])
        with chain.snapshot_and_revert():
            self._iso_set_feed(LDO.address, 2 * 10**ISO_FEED_DECIMALS)
            self._iso_set_feed(WST_ETH.address, 1500 * 10**ISO_FEED_DECIMALS)
            sell = ISO_SELL_AMOUNT
            WST_ETH.transfer(variant.address, sell, from_=self.order_funder)
            order_addr = IStonks(variant.address).placeOrder(1, from_=self.admin).return_value
            order = Account(order_addr)
            _, _, _, o_sell, _, o_valid, _ = Order(order_addr).getOrderDetails()
            assert o_sell == sell and WST_ETH.balanceOf(order) == sell

            if mode == "not_expired":
                # Just placed -> validTo = placement_ts + duration >= the recover tx's block.timestamp.
                with may_revert() as ex:
                    Order(order_addr).recoverTokenFrom(from_=random_account())
                now = chain.blocks["latest"].timestamp  # the reverting tx's block timestamp
                assert o_valid >= now
                assert ex.value == Order.OrderNotExpired(validTo=o_valid, currentTimestamp=now)
                logger.info(f"recoverTokenFrom not-expired -> OrderNotExpired(validTo={o_valid}, now={now})")
                return "not expired"

            # Both remaining modes need the order expired first (the expiry guard precedes the balance
            # guard). Warp comfortably past validTo (duration is ISO_ORDER_DURATION).
            if mode == "dust":
                # Drain the order down to a sub-10-wei residual so the balance guard fires. wstETH is
                # non-rebasing, so the leftover is exact. Impersonate the order to move its sell token.
                leave = random_int(1, MIN_ORDER_RESIDUAL_TO_RECOVER - 1)  # 1..9
                order.balance = 10**18  # gas for the impersonated transfer (rolled back w/ snapshot)
                WST_ETH.transfer(self.order_funder, sell - leave, from_=order)
                assert WST_ETH.balanceOf(order) == leave
                chain.mine(lambda t: t + ISO_ORDER_DURATION + 100)  # expire
                with may_revert() as ex:
                    Order(order_addr).recoverTokenFrom(from_=random_account())
                assert ex.value == Order.InvalidAmountToRecover(amount=leave)
                logger.info(f"recoverTokenFrom dust -> InvalidAmountToRecover(amount={leave})")
                return "dust residual"

            # success: expired, balance == sell (>= 10). A permissionless caller returns the FULL
            # tokenFrom balance to the creating Stonks (the Order's `stonks` == variant).
            chain.mine(lambda t: t + ISO_ORDER_DURATION + 100)  # expire
            stonks_before = WST_ETH.balanceOf(variant)
            order_before = WST_ETH.balanceOf(order)
            assert order_before == sell
            Order(order_addr).recoverTokenFrom(from_=random_account())
            assert WST_ETH.balanceOf(order) == 0
            assert WST_ETH.balanceOf(variant) == stonks_before + order_before
            logger.info(f"recoverTokenFrom success -> {order_before} wstETH returned to creating Stonks")
        return "recovered"

    @flow()
    def flow_order_price_validation(self) -> str | None:
        # Exercise Order.isValidSignature's price-improvement / price-shortfall branches on the
        # ISOLATED trade stack: place an order at a baseline price, then move the controllable stub
        # price up (improvement) or down (shortfall) by a random magnitude before validating. The
        # exact accept (magic) / revert outcome is mirrored in Python from the order's (sell, buy)
        # and the re-quoted estimate. Self-contained: a fresh order per call, no tracked-state change.
        variant, price_tol, max_improve = random.choice([
            (self.iso_stonks_strict, 0, 0),
            (self.iso_stonks_capped, 100, 100),
            (self.iso_stonks_uncapped, 1000, MAX_UINT256),
        ])

        # Baseline prices P0: wstETH = $1500, LDO = $2 (both 8-decimal stub feeds).
        ldo_ans = 2 * 10**ISO_FEED_DECIMALS
        wsteth_ans0 = 1500 * 10**ISO_FEED_DECIMALS
        self._iso_set_feed(LDO.address, ldo_ans)
        self._iso_set_feed(WST_ETH.address, wsteth_ans0)

        # Place a fresh order at P0 (sells the full transferred wstETH balance).
        sell = ISO_SELL_AMOUNT
        WST_ETH.transfer(variant.address, sell, from_=self.order_funder)
        order_addr = IStonks(variant.address).placeOrder(1, from_=self.admin).return_value

        # Baked buyAmount mirror + cross-check against the order (and that the placement consumed the
        # full balance: order sellAmount == transferred amount, since wstETH is non-rebasing).
        buy = self._iso_estimate(sell, wsteth_ans0, ldo_ans, ISO_MARGIN_BPS)
        o_hash, o_from, o_to, o_sell, o_buy, o_valid, _ = Order(order_addr).getOrderDetails()
        assert o_from == WST_ETH.address and o_to == LDO.address
        assert o_sell == sell and o_buy == buy

        # Move the price to P1: up => improvement, down => shortfall, by a random bp magnitude.
        direction = random.choice([1, -1])
        delta_bps = random_int(10, 5000)
        wsteth_ans1 = wsteth_ans0 * (MAX_BASIS_POINTS + direction * delta_bps) // MAX_BASIS_POINTS
        self._iso_set_feed(WST_ETH.address, wsteth_ans1)

        # The re-quoted estimate isValidSignature will compute internally; cross-check the mirror so a
        # mismatch surfaces here rather than as a confusing isValidSignature failure.
        current_est = self._iso_estimate(sell, wsteth_ans1, ldo_ans, ISO_MARGIN_BPS)
        assert IStonks(variant.address).estimateTradeOutput(sell) == current_est

        # Expiry is checked before the price logic. The Order bakes validTo as a *plain* uint32 cast
        # of (placement_ts + duration); once the fuzzer's time-warps push block.timestamp past the
        # uint32 epoch (~year 2107) that cast wraps to a tiny value, so the order is expired on
        # arrival. NEST's executor instead reverts via SafeCast.toUint32, so this is
        # only reachable here, calling Stonks directly. Assert the expiry branch exactly and stop.
        now = chain.blocks["latest"].timestamp
        if o_valid == now:
            return "validity boundary"
        if o_valid < now:
            with may_revert() as ex:
                Order(order_addr).isValidSignature(o_hash, b"")
            assert ex.value == Order.OrderExpired(validTo=o_valid)
            return "order expired"

        # Full (non-partial) order: basisSellAmount == sellAmount.
        outcome, err = self._predict_isvalidsig(sell, buy, sell, current_est, price_tol, max_improve)
        with may_revert() as ex:
            magic = Order(order_addr).isValidSignature(o_hash, b"")

        if outcome == "magic":
            assert ex.value is None and magic == ERC1271_MAGIC_VALUE
            logger.info(f"order price validation: {'up' if direction > 0 else 'down'} {delta_bps}bps -> accept")
            return
        assert ex.value == err
        logger.info(f"order price validation: {'up' if direction > 0 else 'down'} {delta_bps}bps -> {type(err).__name__}")
        return type(err).__name__

    @flow()
    def flow_order_partial_fill(self) -> str | None:
        # Cover Order.isValidSignature on a DRAINED order (availableBalance < sellAmount), across both
        # allowPartialFill settings:
        #  - non-partial order, any drain -> InsufficientSellBalance(sellAmount, availableBalance)
        #    (the guard that forbids partial fills);
        #  - partial order, FULL drain (basisSellAmount == 0) -> InsufficientSellBalance(1, 0);
        #  - partial order, partial drain -> the pro-rated basis math: basisSellAmount =
        #    min(availableBalance, sellAmount); baselineBuyAmount = mulDiv(buyAmount, basisSellAmount,
        #    sellAmount); execution price scaled by basisSellAmount, then improvement/shortfall.
        # Self-contained in a snapshot: the placement + drain + price move all roll back, so the shared
        # wstETH source and the iso pool state are untouched.
        pool = (
            [(v, pt, mi, True) for (v, pt, mi) in self.iso_partial_variants]
            + [(self.iso_stonks_strict, 0, 0, False),
               (self.iso_stonks_capped, 100, 100, False),
               (self.iso_stonks_uncapped, 1000, MAX_UINT256, False),
               # receiver==address(0) resolves to AGENT, so its orders must bake AGENT as the
               # GPv2 receiver too (asserted below via o_recv / the order hash).
               (self.iso_stonks_default_receiver, 100, 100, False)]
        )
        variant, price_tol, max_improve, allow_partial = random.choice(pool)
        ldo_ans = 2 * 10**ISO_FEED_DECIMALS
        wsteth_ans0 = 1500 * 10**ISO_FEED_DECIMALS

        with chain.snapshot_and_revert():
            self._iso_set_feed(LDO.address, ldo_ans)
            self._iso_set_feed(WST_ETH.address, wsteth_ans0)

            # Place a fresh order at P0 selling the full transferred balance.
            sell = ISO_SELL_AMOUNT
            WST_ETH.transfer(variant.address, sell, from_=self.order_funder)
            order_addr = IStonks(variant.address).placeOrder(1, from_=self.admin).return_value
            buy = self._iso_estimate(sell, wsteth_ans0, ldo_ans, ISO_MARGIN_BPS)
            o_hash, o_from, o_to, o_sell, o_buy, o_valid, o_recv = Order(order_addr).getOrderDetails()
            assert o_from == WST_ETH.address and o_to == LDO.address and o_recv == AGENT.address
            assert o_sell == sell and o_buy == buy
            # Verify partiallyFillable is baked exactly as the source Stonks' ALLOW_PARTIAL_FILL.
            assert bytes(o_hash) == self._gpv2_order_hash(
                WST_ETH.address, LDO.address, AGENT.address, o_sell, o_buy, o_valid,
                partially_fillable=allow_partial,
            )

            # Simulate a fill: drain part of the Order's wstETH so availableBalance < sellAmount, or
            # occasionally drain ALL of it. Impersonate the Order (a contract) to move its sell token
            # out; wstETH is non-rebasing, so the remaining balance is exact.
            full_drain = random.random() < 0.15
            drained = sell if full_drain else random_int(sell // 100, sell - sell // 100)
            order_acct = Account(order_addr)
            order_acct.balance = 10**18  # gas for the impersonated transfer
            WST_ETH.transfer(self.order_funder, drained, from_=order_acct)
            basis = sell - drained  # availableBalance; 0 on a full drain

            # Move the price to P1 (up => improvement, down => shortfall).
            direction = random.choice([1, -1])
            delta_bps = random_int(10, 5000)
            wsteth_ans1 = wsteth_ans0 * (MAX_BASIS_POINTS + direction * delta_bps) // MAX_BASIS_POINTS
            self._iso_set_feed(WST_ETH.address, wsteth_ans1)

            now = chain.blocks["latest"].timestamp
            if o_valid == now:
                return "validity boundary"
            if o_valid < now:
                with may_revert() as ex:
                    Order(order_addr).isValidSignature(o_hash, b"")
                assert ex.value == Order.OrderExpired(validTo=o_valid)
                return "order expired"

            if not allow_partial:
                # Non-partial order: availableBalance < sellAmount reverts before any price logic.
                with may_revert() as ex:
                    Order(order_addr).isValidSignature(o_hash, b"")
                assert ex.value == Order.InsufficientSellBalance(required=sell, available=basis)
                logger.info(f"order drain validation: non-partial available={basis} -> InsufficientSellBalance")
                return "nonpartial insufficient balance"

            if full_drain:
                # Partial order, basisSellAmount == 0 -> InsufficientSellBalance(1, availableBalance=0).
                with may_revert() as ex:
                    Order(order_addr).isValidSignature(o_hash, b"")
                assert ex.value == Order.InsufficientSellBalance(required=1, available=0)
                logger.info("order drain validation: partial full-drain -> InsufficientSellBalance")
                return "partial zero basis"

            # Partial basis > 0: the current estimate is computed on the basis; cross-check the mirror.
            current_est = self._iso_estimate(basis, wsteth_ans1, ldo_ans, ISO_MARGIN_BPS)
            assert IStonks(variant.address).estimateTradeOutput(basis) == current_est

            outcome, err = self._predict_isvalidsig(
                sell, buy, basis, current_est, price_tol, max_improve
            )
            with may_revert() as ex:
                magic = Order(order_addr).isValidSignature(o_hash, b"")
            if outcome == "magic":
                assert ex.value is None and magic == ERC1271_MAGIC_VALUE
                result = None
            else:
                assert ex.value == err
                result = type(err).__name__
        logger.info(
            f"order drain validation: partial basis={basis}/{sell} "
            f"{'up' if direction > 0 else 'down'} {delta_bps}bps -> {result}"
        )
        return result

    @flow()
    def flow_order_zero_quote(self) -> str | None:
        # Cover Order.isValidSignature's ZeroQuotableAmount guard (estimateTradeOutput(basisSellAmount)
        # == 0). Realistic prices never quantize the estimate to zero, so place the order at a
        # normal price (buyAmount > 0) then drive a DEGENERATE re-quote into the controllable stub:
        # wstETH priced ~1e-8 USD and LDO ~1e10 USD, so basisSellAmount * priceFrom // priceTo floors to
        # 0 after the margin. Both feed answers stay non-zero, so the router/converter do not revert
        # PriceFromUsdZero/PriceToUsdZero — only the output quantizes. Snapshot-isolated.
        #
        # The companion `originalLimitPrice == 0` guard is provably UNREACHABLE: Stonks._placeOrder
        # rejects minBuyAmount == 0 (InvalidAmount), so buyAmount = max(estimate, minBuyAmount) >= 1,
        # hence originalLimitPrice = mulDiv(buyAmount, 1e18, sellAmount) >= 1e18 / sellAmount > 0. It is
        # a defensive dead branch that cannot be hit without modifying the contract.
        variant = random.choice(
            [self.iso_stonks_strict, self.iso_stonks_capped, self.iso_stonks_uncapped]
            + [v for (v, _, _) in self.iso_partial_variants]
        )
        with chain.snapshot_and_revert():
            # Normal baseline for placement so buyAmount is well-defined and > 0.
            ldo_ans0 = 2 * 10**ISO_FEED_DECIMALS
            wsteth_ans0 = 1500 * 10**ISO_FEED_DECIMALS
            self._iso_set_feed(LDO.address, ldo_ans0)
            self._iso_set_feed(WST_ETH.address, wsteth_ans0)
            sell = ISO_SELL_AMOUNT
            WST_ETH.transfer(variant.address, sell, from_=self.order_funder)
            order_addr = IStonks(variant.address).placeOrder(1, from_=self.admin).return_value
            buy = self._iso_estimate(sell, wsteth_ans0, ldo_ans0, ISO_MARGIN_BPS)
            o_hash, o_from, o_to, o_sell, o_buy, o_valid, _ = Order(order_addr).getOrderDetails()
            assert o_from == WST_ETH.address and o_to == LDO.address
            assert o_sell == sell and o_buy == buy and buy > 0

            # Degenerate re-quote: estimate(sell) floors to 0 while both feeds stay non-zero.
            ldo_ans1 = 10**18
            wsteth_ans1 = 1
            self._iso_set_feed(LDO.address, ldo_ans1)
            self._iso_set_feed(WST_ETH.address, wsteth_ans1)
            assert self._iso_estimate(sell, wsteth_ans1, ldo_ans1, ISO_MARGIN_BPS) == 0
            assert IStonks(variant.address).estimateTradeOutput(sell) == 0

            now = chain.blocks["latest"].timestamp
            if o_valid == now:
                return "validity boundary"
            if o_valid < now:
                with may_revert() as ex:
                    Order(order_addr).isValidSignature(o_hash, b"")
                assert ex.value == Order.OrderExpired(validTo=o_valid)
                return "order expired"

            # Live order, full balance -> basisSellAmount == sellAmount, estimate == 0.
            with may_revert() as ex:
                Order(order_addr).isValidSignature(o_hash, b"")
            assert ex.value == Order.ZeroQuotableAmount(basisSellAmount=sell)
        logger.info(f"order zero-quote: estimate floored to 0 -> ZeroQuotableAmount(basisSellAmount={sell})")
        return "zero quote"

    @flow()
    def flow_order_cancel(self) -> str | None:
        # Cover the Order emergency entrypoints (existing Stonks/Order infra). Admin is the iso Order's
        # manager (the iso Stonks' manager), so onlyEmergencyOperator passes. Two modes:
        #  - "cancel": emergencyCancelAndReturn returns the full tokenFrom balance to the Stonks, revokes
        #    the relayer allowance, flips the cancelled flag, and permanently rejects the order via the
        #    OrderIsCancelled branch of isValidSignature; a second call is idempotent.
        #  - "revoke": emergencyRevokeRelayer revokes only the relayer allowance (funds stay, order is
        #    NOT cancelled), so isValidSignature still returns the magic value at the unchanged price.
        # Snapshot-isolated over the untracked iso subsystem.
        variant = random.choice(
            [self.iso_stonks_strict, self.iso_stonks_capped, self.iso_stonks_uncapped]
            + [v for (v, _, _) in self.iso_partial_variants]
        )
        mode = random.choice(["cancel", "cancel", "cancel", "revoke", "recover"])
        with chain.snapshot_and_revert():
            self._iso_set_feed(LDO.address, 2 * 10**ISO_FEED_DECIMALS)
            self._iso_set_feed(WST_ETH.address, 1500 * 10**ISO_FEED_DECIMALS)
            sell = ISO_SELL_AMOUNT
            WST_ETH.transfer(variant.address, sell, from_=self.order_funder)
            order_addr = IStonks(variant.address).placeOrder(1, from_=self.admin).return_value
            order = Account(order_addr)
            o_hash, _, _, o_sell, _, o_valid, _ = Order(order_addr).getOrderDetails()
            assert o_sell == sell

            # The Order's recoverERC20 override forbids recovering the sell token (admin is the manager,
            # so it passes onlyAdminOrManager and reaches the CannotRecoverTokenFrom guard).
            with may_revert() as ex:
                Order(order_addr).recoverERC20(WST_ETH.address, 1, from_=self.admin)
            assert ex.value == Order.CannotRecoverTokenFrom(token=WST_ETH.address)

            if mode == "recover":
                # recoverERC20 SUCCESS path: a non-tokenFrom token (LDO) sitting on the Order
                # is swept to the Order's AGENT (the factory agent). Fund the Order with LDO from the
                # whale, snapshot AGENT's balance AFTER funding, then recover and assert the exact
                # movement (Order -> AGENT). The sell token (wstETH) is untouched. recoverERC20 has no
                # order-state guard, so this is independent of expiry/cancellation.
                amount = random_int(1, 1000 * E18)
                LDO.transfer(order_addr, amount, from_=AGENT)
                agent_before = LDO.balanceOf(AGENT)
                assert LDO.balanceOf(order) == amount
                Order(order_addr).recoverERC20(LDO.address, amount, from_=self.admin)
                assert LDO.balanceOf(order) == 0
                assert LDO.balanceOf(AGENT) == agent_before + amount
                assert WST_ETH.balanceOf(order) == sell  # the sell token stays put
                logger.info(f"order recover-erc20: {amount} LDO swept to AGENT")
                return

            # Pre-action: the Order holds the full balance with a max relayer allowance; Stonks holds 0.
            assert WST_ETH.balanceOf(order) == sell
            assert WST_ETH.allowance(order, COW_VAULT_RELAYER.address) == MAX_UINT256
            stonks_before = WST_ETH.balanceOf(variant)

            if mode == "revoke":
                # Revoke only: allowance -> 0, funds stay on the order, order remains valid.
                Order(order_addr).emergencyRevokeRelayer(from_=self.admin)
                assert WST_ETH.allowance(order, COW_VAULT_RELAYER.address) == 0
                assert WST_ETH.balanceOf(order) == sell
                now = chain.blocks["latest"].timestamp
                if o_valid <= now:
                    return "validity boundary"
                # Price unchanged since placement -> currentEst == buy -> amount-equality fast path.
                with may_revert() as ex:
                    magic = Order(order_addr).isValidSignature(o_hash, b"")
                assert ex.value is None and magic == ERC1271_MAGIC_VALUE
                logger.info("order revoke-relayer: allowance revoked, order still valid")
                return

            # Cancel: funds returned to the Stonks, relayer allowance revoked, cancelled flag flipped.
            Order(order_addr).emergencyCancelAndReturn(from_=self.admin)
            assert WST_ETH.balanceOf(order) == 0
            assert WST_ETH.balanceOf(variant) == stonks_before + sell
            assert WST_ETH.allowance(order, COW_VAULT_RELAYER.address) == 0

            # cancelled is checked after expiry but before the price logic -> permanent rejection.
            now = chain.blocks["latest"].timestamp
            if o_valid < now:
                with may_revert() as ex:
                    Order(order_addr).isValidSignature(o_hash, b"")
                assert ex.value == Order.OrderExpired(validTo=o_valid)
                return "order expired"
            if o_valid == now:
                return "validity boundary"
            with may_revert() as ex:
                Order(order_addr).isValidSignature(o_hash, b"")
            assert ex.value == Order.OrderIsCancelled()

            # Idempotent: a second cancel returns nothing (balance already 0) and stays cancelled.
            Order(order_addr).emergencyCancelAndReturn(from_=self.admin)
            assert WST_ETH.balanceOf(order) == 0
            assert WST_ETH.balanceOf(variant) == stonks_before + sell
            with may_revert() as ex:
                Order(order_addr).isValidSignature(o_hash, b"")
            assert ex.value == Order.OrderIsCancelled()
        logger.info("order cancel: emergencyCancelAndReturn -> funds returned, allowance revoked, OrderIsCancelled")

    @flow()
    def flow_add_liquidity(self) -> str | None:
        # Permissionless. Deposits balanced LDO/wstETH into the Curve pool (LP mode only). The status
        # and the balanced (ldo, stEth) amounts are predicted from the local model; lpTokensMinted is
        # Curve-internal so it is read from the tx and only the executor LP balance delta is tracked.
        #
        # Bias toward the Eligible deposit path: when in LP mode, ensure both sides hold enough value
        # for an above-min balanced deposit so the core deposit actually executes. The guard branches
        # (not-in-lp / zero-balance / below-min / divergence) stay covered by treasury mode, the
        # unbiased remainder, and the dedicated flows. Funding (and mirroring)
        # MUST happen before the prediction so _predict_add_liquidity reads the same balances the tx
        # will, and before reading the pool EMA (a plain token transfer never moves the pool).
        # Fund ADAPTIVELY to the current minDepositValueUsd (see _fund_executor_for_lp_deposit).
        if self.exec_lp_mode and random.random() < 0.85:
            self._fund_executor_for_lp_deposit()
        caller = random_account()
        # Predict against the PENDING block: the addLiquidity tx mines one block after this read, and
        # the divergence gate's pool EMA is time-decaying, so reading it at "pending" (== the tx's
        # block) keeps the exact poolPrice/divergenceBps match even when the EMA is not at rest — which
        # flow_steth_rebase now makes reachable here by shifting stEthPerToken into the divergence band.
        status, ldo_amount, steth_amount, deposit_value_usd, div_error = self._predict_add_liquidity(block="pending")

        # `tx` stays None on a revert (addLiquidity never returns); the outcome helper only reads it
        # on the Eligible success path, after asserting ex.value is None.
        tx = None
        with may_revert() as ex:
            tx = self.executor.addLiquidity(from_=caller)

        return self._assert_add_liquidity_outcome(
            caller, status, ldo_amount, steth_amount, deposit_value_usd, div_error, ex, tx,
            persist=True,
        )

    @flow()
    def flow_add_liquidity_zero_steth(self) -> str | None:
        # Cover addLiquidity's ZeroStEthBalance precondition revert (LP mode,
        # LDO > 0, stETH == 0), which the aggressive dual-side LP funding made effectively unreachable.
        # An amount-based stETH transfer always leaves ~1 wei behind (share rounding), so the only way
        # to reach an EXACT zero balance is to move ALL of the executor's shares via Lido.transferShares.
        # Constructed deterministically inside a snapshot: ensure the LDO side is non-zero, move every
        # share of the executor's stETH out (impersonating the executor), then assert the exact
        # ZeroStEthBalance revert. Fully snapshot-isolated; the Python mirror is never touched.
        if not self.exec_lp_mode:
            return "not lp mode"
        with chain.snapshot_and_revert():
            if self.balances[LDO.address][self.executor.address] == 0:
                LDO.transfer(self.executor, 1_000 * E18, from_=AGENT)
            shares = self.steth_shares[self.executor.address]
            if shares > 0:
                # gas for the impersonated executor tx (reverted with the snapshot); the executor's
                # code is NOT run — this is a plain share transfer originating from its address.
                self.executor.balance = 10**18
                ILido(ST_ETH.address).transferShares(self.treasury.address, shares, from_=self.executor)
            with may_revert() as ex:
                self.executor.addLiquidity(from_=random_account())
            assert ex.value == BuybackExecutor.ZeroStEthBalance()
        return "zero steth"

    @flow()
    def flow_direct_on_steth_allocated(self) -> str | None:
        # Direct ALLOCATOR_ROLE call to onStEthAllocated (an EOA holds the role), exercising the hook
        # in isolation from allocate(): the expired-order sweep, the LP-mode reservation math, and the
        # no-forward branch (stEthAmountToSell < minAllowedOrderAmount -> forwarded == 0).
        if random.random() < 0.15:
            caller = random_account()
            if caller != self.alloc_eoa:
                with may_revert() as ex:
                    self.executor.onStEthAllocated(from_=caller)
                assert ex.value == self._access_control_error(caller, bytes(self.allocator_role))
                return "unauthorized"

        with may_revert() as ex:
            tx = self.executor.onStEthAllocated(from_=self.alloc_eoa)
        if self.exec_paused:
            assert ex.value == Error("Pausable: paused")
            return "paused"
        assert ex.value is None
        now = chain.blocks["latest"].timestamp
        # Same hook body as allocate()'s tail: sweep an expired order, then forward to Stonks.
        self._maybe_sweep_order(now, tx, self.exec_stonks)
        free_steth, forwarded = self._mirror_forward_to_stonks(tx)
        logger.info(f"direct onStEthAllocated free={free_steth} forwarded={forwarded}")

    @flow()
    def flow_pool_divergence_gate(self) -> str | None:
        # Actively trigger addLiquidity's PoolPriceDivergenceTooHigh gate. Fully self-contained inside
        # a snapshot: temporarily drop the tolerance to its 1-bp minimum, seed the pool well above
        # poolBootstrapMinTvlUsd, skew its spot with a one-sided swap, then warp so the pool EMA fully
        # converges to the skewed spot. At rest the EMA is stable across the prediction->tx block
        # boundary, so the mirrored divergence prediction (poolPrice / oraclePrice / divergenceBps)
        # exactly matches the revert. The snapshot rolls back the pool, the seed, and the tolerance.
        if not self.exec_lp_mode:
            return "not lp mode"

        # Both executor sides must be non-zero (tracked) so the divergence gate, not a zero-balance
        # guard, is reached. Funded OUTSIDE the snapshot so the mirror the prediction reads stays exact.
        if self.balances[LDO.address][self.executor.address] == 0:
            LDO.transfer(self.executor, 1_000 * E18, from_=AGENT)
            self.balances[LDO.address][self.executor.address] += 1_000 * E18
        if self._steth_balance(self.executor) == 0:
            ST_ETH.transfer(self.executor, 10 * E18, from_=STETH_WHALE)
            self.steth_shares[self.executor.address] += self.lido.getSharesByPooledEth(10 * E18)

        saved_tol = self.exec_div_tol
        with chain.snapshot_and_revert():
            # 1) Force the gate to bite on any divergence: minimum tolerance (1 bp). Mirror tracked so
            #    the prediction agrees; restored at the end (chain reverts the on-chain value anyway).
            self.executor.setPoolPriceDivergenceToleranceBps(1, from_=self.admin)
            self.exec_div_tol = 1

            # 2) Seed the pool with ~$1.8M balanced liquidity (comfortably >= any valid
            #    poolBootstrapMinTvlUsd, whose max is $1M), so the divergence gate is enforced.
            seed_steth = 300 * E18
            ST_ETH.transfer(self.admin, seed_steth, from_=STETH_WHALE)
            ST_ETH.approve(self.wsteth, seed_steth, from_=self.admin)
            seed_wsteth = self.wsteth.wrap(seed_steth, from_=self.admin).return_value
            price_scale = self.curve_pool.price_scale()
            seed_ldo = seed_wsteth * price_scale // E18
            # A 20%-of-reserve one-sided swap moves the spot far past 1 bp yet stays well inside the
            # TwocryptoNG newton solver's comfort zone (no convergence revert).
            skew_ldo = seed_ldo // 5
            LDO.transfer(self.admin, seed_ldo + skew_ldo, from_=AGENT)
            LDO.approve(self.curve_pool, seed_ldo, from_=self.admin)
            WST_ETH.approve(self.curve_pool, seed_wsteth, from_=self.admin)
            self.curve_pool.add_liquidity([seed_ldo, seed_wsteth], 0, from_=self.admin)

            # 3) Skew the spot (LDO -> wstETH raises LDO-per-wstETH), then warp 30 days so the EMA
            #    fully converges to the post-skew last_prices (alpha rounds to 0 for any plausible
            #    ma_exp_time), making price_oracle() stable across the prediction->tx block boundary.
            LDO.approve(self.curve_pool, skew_ldo, from_=self.admin)
            self.curve_pool.exchange(0, 1, skew_ldo, 0, from_=self.admin)
            chain.mine(lambda t: t + 30 * ONE_DAY)

            # 4) Predict + assert. With the pool EMA at rest the prediction is deterministic.
            caller = random_account()
            status, ldo_amount, steth_amount, deposit_value_usd, div_error = self._predict_add_liquidity()
            # PoolPriceDivergenceTooHigh is the expected (reverting) outcome here, so `tx` stays None;
            # the outcome helper only dereferences it on the Eligible success path.
            tx = None
            with may_revert() as ex:
                tx = self.executor.addLiquidity(from_=caller)
            result = self._assert_add_liquidity_outcome(
                caller, status, ldo_amount, steth_amount, deposit_value_usd, div_error, ex, tx,
                persist=False,
            )
            # Restore the tolerance mirror; the snapshot reverts the on-chain value to match.
            self.exec_div_tol = saved_tol
        logger.info(f"divergence-gate probe -> {result}")
        return result

    def _assert_liquidity_removed(
        self, tx, caller: Address, lp_amount: int, ldo_amount: int, steth_amount: int
    ) -> None:
        """Assert the single BuybackExecutor.LiquidityRemoved event.

        The event's 4th field is the RAW wstETH withdrawn from the Curve pool
        (`wstEthAmount`), emitted BEFORE removeLiquidityAndRecoverToTreasury unwraps it -- NOT the
        unwrapped stETH. caller/lpAmount/ldoAmount are asserted exactly; the reported wstEthAmount is
        tied to the returned/transferred stETH via the unwrap rate -- wstETH.unwrap(x) returns
        getPooledEthByShares(x) == getStETHByWstETH(x), so this holds exactly (no rounding slack)."""
        removed = [e for e in tx.events if isinstance(e, BuybackExecutor.LiquidityRemoved)]
        assert len(removed) == 1
        ev = removed[0]
        assert ev.caller == caller
        assert ev.lpAmount == lp_amount
        assert ev.ldoAmount == ldo_amount
        assert self.wsteth.getStETHByWstETH(ev.wstEthAmount) == steth_amount

    @flow()
    def flow_remove_liquidity(self) -> str | None:
        # MANAGER_ROLE-gated. Burns LP, unwraps wstETH, and sends LDO + stETH to the treasury.
        lp_balance = self.balances[self.lp_token.address][self.executor.address]

        # Unauthorized caller: any non-manager account reverts with the AccessControl error.
        if random.random() < 0.1:
            caller = random_account()
            with may_revert() as ex:
                self.executor.removeLiquidityAndRecoverToTreasury(1, 0, 0, from_=caller)
            assert ex.value == self._access_control_error(caller, self.manager_role)
            return "unauthorized"

        # A FULL-position removal (lpAmount == lp_balance == pool total
        # supply) IGNORES the min-out floors entirely. Curve TwoCryptoNG remove_liquidity skips the
        # per-coin `withdraw_amounts[i] >= _min_amounts[i]` assertion on a balanced full-supply
        # withdrawal, and the executor is the pool's SOLE LP (so lp_balance == total supply) — which
        # is exactly the natural "remove everything to the treasury" call. Setting BOTH floors
        # astronomically high must therefore still SUCCEED, proving minLdoAmount_/minWstEthAmount_ are
        # dead parameters in the common case (the manager's only slippage guard is disabled).
        if random.random() < 0.1 and lp_balance > 0:
            # Sole-LP precondition for the Curve skip branch: executor LP == pool total supply.
            assert self.lp_token.totalSupply() == lp_balance
            with may_revert() as ex:
                tx = self.executor.removeLiquidityAndRecoverToTreasury(
                    lp_balance, 2**255, 2**255, from_=self.admin
                )
            # The impossible floors did NOT cause a revert -> the slippage guard was bypassed.
            assert ex.value is None
            ldo_amount, steth_amount = tx.return_value
            self._assert_liquidity_removed(
                tx, self.admin.address, lp_balance, ldo_amount, steth_amount
            )
            self.balances[self.lp_token.address][self.executor.address] -= lp_balance
            self.balances[LDO.address][self.treasury.address] += ldo_amount
            self.steth_shares[self.treasury.address] += self.lido.getSharesByPooledEth(steth_amount)
            # The pool's LDO reserve drops by exactly the withdrawn LDO (a full withdrawal empties it).
            self.pool_ldo_reserve -= ldo_amount
            logger.info(
                f"full removal {lp_balance} LP ignored 2**255 floors -> "
                f"{ldo_amount} LDO + {steth_amount} stETH"
            )
            return

        # Slippage floor above the achievable output makes the Curve pool revert (no state change).
        #
        # BuybackExecutor delegates ALL slippage protection to Curve's
        # remove_liquidity([minLdoAmount_, minWstEthAmount_]) and adds no independent floor check.
        # Curve's TwoCryptoNG remove_liquidity SKIPS the `withdraw_amounts[i] >= _min_amounts[i]`
        # assertion on the balanced full-withdrawal path (_amount == total_supply). The executor is the
        # pool's sole LP, so its LP balance equals the pool total supply; a full-position removal
        # therefore ignores the min-out floors entirely (the manager's slippage guard is silently
        # disabled in the common case). To keep this revert assertion valid we only exercise a *partial*
        # withdrawal (lp_amount < total_supply == lp_balance), which still goes through Curve's slippage
        # check and reverts as expected.
        if random.random() < 0.1 and lp_balance > 1:
            lp_amount = random_int(1, lp_balance - 1)
            with may_revert() as ex:
                self.executor.removeLiquidityAndRecoverToTreasury(
                    lp_amount, 2**255, 2**255, from_=self.admin
                )
            # The revert must originate in Curve's slippage check, NOT in the executor's own logic. An
            # exact string match is infeasible: Curve's TwoCryptoNG remove_liquidity slippage guard is
            # a Vyper assert whose revert data is version-specific/opaque (often empty). So tighten as
            # far as is sound — a non-None revert that is none of the executor's named user errors
            # (lpAmount was already validated non-zero and <= balance, so an executor error here would
            # signal a real bug, e.g. the floors being checked against the wrong side).
            assert ex.value is not None
            assert not isinstance(ex.value, (
                BuybackExecutor.ZeroLpAmount,
                BuybackExecutor.InsufficientLpTokenBalance,
            )), f"unexpected executor-side revert on partial slippage: {ex.value}"
            return "slippage revert"

        # Pick a zero / over-balance / valid LP amount.
        r = random.random()
        if r < 0.2:
            lp_amount = 0
        elif r < 0.35 or lp_balance == 0:
            lp_amount = lp_balance + random_int(1, 10**18)
        else:
            lp_amount = random_int(1, lp_balance)

        # On a PARTIAL removal (lpAmount < total supply) Curve DOES enforce the min-out
        # floors. Half the time, fuzz NON-ZERO floors that are guaranteed to pass and assert they were
        # honored — the complement of the partial slippage-REVERT branch above. Learn the exact
        # realized output via a snapshotted dry-run (deterministic across the snapshot, since
        # remove_liquidity is a pure function of reserves + supply and no other tx intervenes), then
        # floor at exactly the LDO out and at the re-wrapped stETH out (a lower bound on the wstETH
        # withdrawn, since unwrap then re-wrap each round down), so the real call clears both floors.
        min_ldo = min_wsteth = 0
        use_floors = False
        if random.random() < 0.5 and 0 < lp_amount < lp_balance:
            with chain.snapshot_and_revert():
                with may_revert() as dex:
                    dtx = self.executor.removeLiquidityAndRecoverToTreasury(
                        lp_amount, 0, 0, from_=self.admin
                    )
                if dex.value is None:
                    learned_ldo, learned_steth = dtx.return_value
                    cand_ldo = learned_ldo
                    cand_wsteth = self.wsteth.getWstETHByStETH(learned_steth)
                    if cand_ldo > 0 and cand_wsteth > 0:
                        min_ldo, min_wsteth, use_floors = cand_ldo, cand_wsteth, True

        with may_revert() as ex:
            tx = self.executor.removeLiquidityAndRecoverToTreasury(
                lp_amount, min_ldo, min_wsteth, from_=self.admin
            )

        if lp_amount == 0:
            assert ex.value == BuybackExecutor.ZeroLpAmount()
            return "zero lp"
        if lp_amount > lp_balance:
            assert ex.value == BuybackExecutor.InsufficientLpTokenBalance(
                requested=lp_amount, available=lp_balance
            )
            return "insufficient lp"

        # Balanced Curve removal is proportional (withdrawn[i] = balances(i) * lpAmount / supply), so a
        # dust lpAmount can floor the wstETH side to zero, after which the executor's wstETH.unwrap(0)
        # reverts. Whether the proportional wstETH rounds to zero is a Curve-internal boundary, so the
        # success-vs-revert decision is taken from the actual result rather than predicted; only the
        # exact dust-unwrap revert string is accepted here (lpAmount was already validated as non-zero
        # and <= balance, so no other revert is legitimate).
        #
        # For this pool Curve burns the full lpAmount (no internal -1), so branching on the real
        # outcome (rather than a predicted bound) keeps the model exact regardless of Curve's rounding.
        if ex.value is not None:
            assert ex.value == Error("wstETH: zero amount unwrap not allowed")
            return "dust unwrap revert"

        ldo_amount, steth_amount = tx.return_value
        self._assert_liquidity_removed(
            tx, self.admin.address, lp_amount, ldo_amount, steth_amount
        )
        if use_floors:
            # Curve enforced the non-zero floors on this partial withdrawal and the realized output
            # cleared both (the LDO floor was the exact predicted out; the wstETH floor a lower bound).
            assert ldo_amount >= min_ldo
            assert steth_amount >= self.wsteth.getStETHByWstETH(min_wsteth)
        # LP burned from the executor; LDO and (unwrapped) stETH land on the treasury.
        self.balances[self.lp_token.address][self.executor.address] -= lp_amount
        self.balances[LDO.address][self.treasury.address] += ldo_amount
        self.steth_shares[self.treasury.address] += self.lido.getSharesByPooledEth(steth_amount)
        # The pool's LDO reserve drops by exactly the withdrawn LDO (the value the pool returned).
        self.pool_ldo_reserve -= ldo_amount
        logger.info(
            f"removeLiquidity {lp_amount} LP -> {ldo_amount} LDO + {steth_amount} stETH"
            f"{' (floors enforced)' if use_floors else ''}"
        )

    @flow()
    def flow_remove_liquidity_third_party(self) -> str | None:
        # Demonstrate the complement of the sole-LP full-removal case — the min-out floors are dead ONLY on a
        # full-SUPPLY withdrawal (where the executor is the sole LP). The NEST Curve pool is
        # permissionless, so model a THIRD PARTY adding LP: the executor's full-BALANCE removal is then
        # a sub-supply (proportional) withdrawal, on which Curve DOES enforce the caller's
        # minLdoAmount_/minWstEthAmount_ floors. Setting both floors astronomically high must therefore
        # REVERT here (unlike the sole-LP full-removal, which silently ignores them and
        # succeeds). Snapshot-isolated: the third-party deposit and the (reverting) removal both roll
        # back, so the executor remains the sole LP and invariant_curve_pool still holds afterwards.
        lp_balance = self.balances[self.lp_token.address][self.executor.address]
        if lp_balance == 0:
            return "no executor lp"
        with chain.snapshot_and_revert():
            # A third party (admin) seeds a small balanced position, so executor LP < pool total supply.
            seed_steth = 5 * E18
            ST_ETH.transfer(self.admin, seed_steth, from_=STETH_WHALE)
            ST_ETH.approve(self.wsteth, seed_steth, from_=self.admin)
            seed_wsteth = self.wsteth.wrap(seed_steth, from_=self.admin).return_value
            seed_ldo = seed_wsteth * self.curve_pool.price_scale() // E18
            LDO.transfer(self.admin, seed_ldo, from_=AGENT)
            LDO.approve(self.curve_pool, seed_ldo, from_=self.admin)
            WST_ETH.approve(self.curve_pool, seed_wsteth, from_=self.admin)
            minted = self.curve_pool.add_liquidity([seed_ldo, seed_wsteth], 0, from_=self.admin).return_value
            # Precondition for the proportional (floor-enforcing) branch: executor LP < total supply.
            assert minted > 0

            # The executor's full-BALANCE removal is now a sub-SUPPLY proportional withdrawal, so Curve
            # enforces the floors and the impossible 2**255 floors revert. The
            # revert is Curve's opaque Vyper slippage assert, so assert only that it reverted and that
            # it is NOT one of the executor's own user errors (which would signal a real bug).
            with may_revert() as ex:
                self.executor.removeLiquidityAndRecoverToTreasury(
                    lp_balance, 2**255, 2**255, from_=self.admin
                )
            assert ex.value is not None
            assert not isinstance(ex.value, (
                BuybackExecutor.ZeroLpAmount,
                BuybackExecutor.InsufficientLpTokenBalance,
            )), f"unexpected executor-side revert (expected Curve slippage): {ex.value}"
        logger.info("third-party LP: executor full-balance removal enforces min-out floors")
        return "third-party lp floors enforced"

    @flow()
    def flow_pause(self) -> str | None:
        # EMERGENCY_ROLE-gated pause/unpause plus the whenNotPaused gating of the executor entrypoints.
        # Kept self-contained: the executor is always left unpaused so other flows are unaffected.
        if random.random() < 0.15:
            caller = random_account()
            with may_revert() as ex:
                self.executor.pause(from_=caller)
            assert ex.value == self._access_control_error(caller, self.emergency_role)
            return "unauthorized"

        tx = self.executor.pause(from_=self.admin)
        assert Pausable.Paused(account=self.admin.address) in tx.events
        self.exec_paused = True

        # Double pause reverts; paused entrypoints revert with the Pausable string.
        with may_revert() as ex:
            self.executor.pause(from_=self.admin)
        assert ex.value == Error("Pausable: paused")
        with may_revert() as ex:
            self.executor.addLiquidity(from_=random_account())
        assert ex.value == Error("Pausable: paused")
        with may_revert() as ex:
            self.executor.placeOrder(from_=random_account())
        assert ex.value == Error("Pausable: paused")
        # onStEthAllocated is whenNotPaused too: the Pausable guard fires before the role check even
        # for the authorized ALLOCATOR_ROLE EOA.
        with may_revert() as ex:
            self.executor.onStEthAllocated(from_=self.alloc_eoa)
        assert ex.value == Error("Pausable: paused")

        tx = self.executor.unpause(from_=self.admin)
        assert Pausable.Unpaused(account=self.admin.address) in tx.events
        self.exec_paused = False

        with may_revert() as ex:
            self.executor.unpause(from_=self.admin)
        assert ex.value == Error("Pausable: not paused")

    @flow()
    def flow_recover(self) -> str | None:
        # MANAGER_ROLE-gated asset recovery to the treasury, on either NEST contract.
        target = random.choice([self.allocator, self.executor])
        ether_evt = (
            BuybackAllocator.EtherRecovered
            if target is self.allocator
            else BuybackExecutor.EtherRecovered
        )
        erc20_evt = (
            BuybackAllocator.ERC20Recovered
            if target is self.allocator
            else BuybackExecutor.ERC20Recovered
        )

        if random.random() < 0.5:
            # recoverEther: sweeps the whole ETH balance to the treasury.
            if random.random() < 0.15:
                caller = random_account()
                with may_revert() as ex:
                    target.recoverEther(from_=caller)
                assert ex.value == self._access_control_error(caller, self.manager_role)
                return "unauthorized ether"
            amount = random_int(0, 10 * E18)
            target.balance = amount
            tx = target.recoverEther(from_=self.admin)
            assert ether_evt(amount=amount) in tx.events
            self.treasury_eth += amount
            logger.info(f"recovered {amount} wei ETH from {target.address}")
            return

        # recoverERC20: transfers `amount` (<= balance) of a held token to the treasury. The
        # executor also tracks wstETH (transiently held during addLiquidity), so include it for full
        # token coverage. The LP (curve) token is intentionally EXCLUDED: recovering it to the treasury
        # would break the executor's sole-LP precondition that flow_remove_liquidity's full-position
        # branch depends on (totalSupply == executor LP balance).
        token = ST_ETH if target is self.allocator else random.choice([ST_ETH, LDO, WST_ETH])
        if token is ST_ETH:
            bal = self._steth_balance(target)
        else:
            bal = self.balances[token.address][target.address]
        if random.random() < 0.15:
            caller = random_account()
            with may_revert() as ex:
                target.recoverERC20(token.address, 0, from_=caller)
            assert ex.value == self._access_control_error(caller, self.manager_role)
            return "unauthorized erc20"

        # Occasionally request MORE than the balance so the SafeERC20 failure path is hit. stETH's
        # share-based transfer reverts with the exact "BALANCE_EXCEEDED" string when over-drawn.
        if token is ST_ETH and random.random() < 0.15:
            over = bal + random_int(1, 10 * E18)
            with may_revert() as ex:
                target.recoverERC20(token.address, over, from_=self.admin)
            assert ex.value == Error("BALANCE_EXCEEDED")
            return "over balance erc20"

        amount = random_int(0, bal)
        tx = target.recoverERC20(token.address, amount, from_=self.admin)
        assert erc20_evt(token=token.address, amount=amount) in tx.events
        if token is ST_ETH:
            moved = self.lido.getSharesByPooledEth(amount)
            self.steth_shares[target.address] -= moved
            self.steth_shares[self.treasury.address] += moved
        else:
            self.balances[token.address][target.address] -= amount
            self.balances[token.address][self.treasury.address] += amount
        logger.info(f"recovered {amount} {token.address} from {target.address}")

    @flow()
    def flow_advance_time(self) -> str | None:
        # Bounded sub-day to 30-day jumps exercise reserve accrual across days and daily/yearly window
        # rolls. The cumulative warp is capped at MAX_TOTAL_WARP from the fork base so the oracle stays
        # within STALENESS (feeds never go stale) and block.timestamp stays below the uint32 validTo
        # ceiling — keeping the economic happy paths reachable for the whole sequence.
        now = chain.blocks["latest"].timestamp
        ceiling = self.fork_timestamp + MAX_TOTAL_WARP
        if now >= ceiling:
            return "warp budget exhausted"
        dt = min(random_int(3600, WARP_MAX_STEP), ceiling - now)
        chain.mine(lambda t: t + dt)

    @flow()
    def flow_steth_rebase(self) -> str | None:
        # Move stETH's pooledEth-per-share — the one stETH condition the static fork never produces on
        # its own — so the rest of the sequence runs under a shifted rate. This makes the previously
        # unreachable "rate moved after an order/balance was staged" states reachable, most importantly
        # a NEGATIVE rebase dropping the live tracked Order's stETH below its baked sellAmount, so
        # isValidSignature reverts InsufficientSellBalance with NOTHING filled (asserted in
        # flow_validate_order). It also shifts placeOrder sizing, the expired-order residual sweep, the
        # addLiquidity deposit/divergence sizing (wstEth USD value moves with stEthPerToken), the
        # allocator's balance-bound clamp, and the next pushTokenRate's share->stETH valuation. Every
        # stETH conversion in the model reads the LIVE rate, so NOTHING needs re-mirroring.
        #
        # Bias toward small realistic daily moves (a Lido rebase is a few bps, almost always positive),
        # with an occasional larger stress move of either sign. When a live order exists, sometimes pick
        # a negative move big enough to under-fund it so the shortfall branch is actually reached.
        now = chain.blocks["latest"].timestamp
        live_order = self.last_order != Address(0) and now <= self.last_order_valid_to
        r = random.random()
        if live_order and r < 0.25:
            bps = -random_int(50, 3000)  # under-fund the live order -> InsufficientSellBalance
        elif r < 0.80:
            bps = random_int(1, 40) * (1 if random.random() < 0.85 else -1)  # realistic daily-ish
        else:
            bps = random_int(50, 2000) * (1 if random_bool() else -1)  # stress, either sign
        if not self._steth_rebase(bps):
            return "rate band"  # skipped to keep the cumulative ratio near the fork baseline
        logger.info(f"stETH rebase {bps:+d}bps (live_order={live_order})")
        return "rebase up" if bps >= 0 else "rebase down"

    @flow()
    def flow_oracle_staleness(self) -> str | None:
        # The main oracle is kept fresh (long STALENESS + bounded warps), so the happy paths stay
        # reachable. To still cover the oracle-unavailable degradation branches, force the feeds stale
        # INSIDE a snapshot (re-configure with a 1-second staleness; the real mainnet feeds' updatedAt
        # is frozen at fork time, so every read is immediately stale) and assert graceful degradation,
        # then roll everything back so no mirrored state is disturbed.
        S = BuybackAllocator.AllocationStatus
        with chain.snapshot_and_revert():
            self.oracle_router.setEthUsdBridge(1, from_=self.admin)
            self.oracle_router.setTokenFeed(
                ST_ETH.address, IOracleRouter.QuoteDenomination.ETH, 1, True, from_=self.admin
            )
            self.oracle_router.setTokenFeed(
                LDO.address, IOracleRouter.QuoteDenomination.ETH, 1, True, from_=self.admin
            )

            # A direct price read now reverts a stale-feed error.
            with may_revert() as ex:
                self.oracle_router.getUsdPrices(ST_ETH.address, ST_ETH.address)
            assert isinstance(ex.value, _ORACLE_READ_ERRORS)

            # allocate still checkpoints (oracle-free), then cannot price stETH. The skip reason is
            # NoAvailableBudget when the post-checkpoint budget is non-positive, else QuoteUnavailable.
            caller = random_account()
            tx = self.allocator.allocate(from_=caller)
            now = tx.block.timestamp
            total_rev = sum(self.cumulative_usd[s.address] for s in self.revenue_sources)
            reserve = self._expected_reserve(now)
            delta = _trunc_div(
                (total_rev - self.last_total_revenue_usd - reserve) * self.surplus_share_bp,
                MAX_BASIS_POINTS,
            )
            available = max(self.budget_usd + delta, 0)
            reason = S.NoAvailableBudget if available == 0 else S.QuoteUnavailable
            assert BuybackAllocator.AllocationSkipped(caller=caller.address, reason=reason) in tx.events
            assert not any(isinstance(e, BuybackAllocator.Allocated) for e in tx.events)

            # convertPendingRevenueToUSD with a non-empty bucket reverts the oracle error (the bucket
            # write is rolled back, preserving pending). Empty buckets are a no-op, so pick a funded one.
            src = next(
                (s for s in self.revenue_sources if self.pending_steth[s.address] > 0), None
            )
            if src is not None:
                with may_revert() as ex:
                    src.convertPendingRevenueToUSD(from_=random_account())
                assert isinstance(ex.value, _ORACLE_READ_ERRORS)

            # placeOrder: the non-oracle guards (live order, insufficient balance) are checked before
            # the oracle quote, so assert exactly the same branch ladder as flow_place_order — only now
            # the would-succeed path instead reverts at estimateTradeOutput's stale oracle read.
            with may_revert() as ex:
                self.executor.placeOrder(from_=random_account())
            now = chain.blocks["latest"].timestamp
            sweeps = self.last_order != Address(0) and now > self.last_order_valid_to
            live_blocks = self.last_order != Address(0) and now <= self.last_order_valid_to
            stonks_shares_after = self.steth_shares[self.exec_stonks]
            if sweeps:
                residual = self.lido.getPooledEthByShares(self.order_shares.get(self.last_order, 0))
                if residual >= MIN_ORDER_RESIDUAL_TO_RECOVER:
                    stonks_shares_after += self.lido.getSharesByPooledEth(residual)
            stonks_balance = self.lido.getPooledEthByShares(stonks_shares_after)
            sell_amount = min(stonks_balance, self.exec_max_order)
            if live_blocks:
                assert ex.value == BuybackExecutor.LiveOrderInPlace(
                    order=self.last_order, validTo=self.last_order_valid_to
                )
            elif sell_amount < self.exec_min_order:
                assert ex.value == BuybackExecutor.InsufficientStonksBalance(
                    balance=stonks_balance, minAllowedOrderAmount=self.exec_min_order
                )
            else:
                # estimateTradeOutput reads the stale oracle directly -> reverts an oracle error.
                assert ex.value is not None and isinstance(ex.value, _ORACLE_READ_ERRORS)

            # addLiquidity: _predict_add_liquidity already routes through _try_ldo_steth_prices, which
            # returns None under a stale feed -> OraclePriceUnavailable (when in LP mode with non-zero
            # balances; otherwise the zero-balance / not-in-LP guards fire first, also oracle-free).
            caller2 = random_account()
            al_status, al_ldo, al_steth, al_dep, al_div = self._predict_add_liquidity()
            al_tx = None
            with may_revert() as ex:
                al_tx = self.executor.addLiquidity(from_=caller2)
            self._assert_add_liquidity_outcome(
                caller2, al_status, al_ldo, al_steth, al_dep, al_div, ex, al_tx, persist=False
            )

            # onStEthAllocated while in LP mode holding LDO: _computeLpModeFreeStEth must value the
            # LDO reserve, but the try/catch oracle read fails under a stale feed, so the safety
            # branch returns 0 -> stEthToSell = freeStEth/2 = 0 < minAllowedOrderAmount -> nothing is
            # forwarded. freeStEth is 0 regardless of any expired-order sweep that runs first, so the
            # assertion holds without mirroring it -- and it MUST NOT, since the snapshot rolls back
            # every on-chain change while the Python mirror persists.
            if (
                self.exec_lp_mode
                and not self.exec_paused
                and self.balances[LDO.address][self.executor.address] > 0
            ):
                oa_tx = self.executor.onStEthAllocated(from_=self.alloc_eoa)
                assert (
                    BuybackExecutor.AllocationProcessed(
                        stonks=self.exec_stonks, freeStEth=0, forwardedToStonks=0
                    )
                    in oa_tx.events
                )

    # --------------------------------------------------- HIGH: source set + checkpoint

    @flow()
    def flow_add_revenue_source(self) -> str | None:
        r = random.random()

        # Duplicate registration reverts (and validates the on-chain set membership).
        if r < 0.1 and 0 < len(self.revenue_sources) < MAX_REVENUE_SOURCES:
            dup = random.choice(self.revenue_sources)
            with may_revert() as ex:
                self.allocator.addRevenueSource(dup, from_=self.admin)
            assert ex.value == BuybackAllocator.RevenueSourceAlreadyRegistered()
            return "duplicate"

        # A contract that does not advertise IRevenueSource via ERC-165 is rejected.
        if r < 0.2:
            with may_revert() as ex:
                self.allocator.addRevenueSource(self.executor.address, from_=self.admin)
            assert ex.value == BuybackAllocator.RevenueSourceUnsupported(source=self.executor.address)
            return "unsupported"

        # The zero address is rejected (checked before the ERC-165 / cap / duplicate guards).
        if r < 0.3:
            with may_revert() as ex:
                self.allocator.addRevenueSource(Address(0), from_=self.admin)
            assert ex.value == BuybackAllocator.RevenueSourceZeroAddress()
            return "zero address"

        source = StakingRevenueSource.deploy(self.oracle_router, LIDO_LOCATOR)
        at_cap = len(self.revenue_sources) >= MAX_REVENUE_SOURCES
        # Track the new (deployed) source up front so the revenue invariant covers it even if the
        # registration reverts at the cap. A fresh source starts fully zeroed.
        self.all_sources.append(source)
        self.pending_steth[source.address] = 0
        self.last_report_ts[source.address] = 0
        self.cumulative_usd[source.address] = 0

        # ~Half the time, pre-accrue NON-ZERO cumulative revenue on the source BEFORE
        # registering it, so addRevenueSource's anti-double-counting bump
        # (lastTotalRevenueUSD += source.getCumulativeRevenueUSD(), math.md §2.8) is exercised with a
        # real value rather than the always-0 of a freshly deployed source. A source built on the
        # REAL locator accrues via the impersonated rebase receiver (pushTokenRate), then settles to
        # USD (convertPendingRevenueToUSD) — identical to the registered-source revenue path.
        if not at_cap and random.random() < 0.5:
            now_ts = chain.blocks["latest"].timestamp
            report_ts = max(self.last_report_ts[source.address] + 1, now_ts) + random_int(0, 100)
            shares = random_int(10**18, 10**22)
            push_tx = source.pushTokenRate(report_ts, 0, 0, 0, 0, 0, shares, from_=self.rebase_receiver)
            self._mirror_source_push(source, report_ts, shares, push_tx)
            pending = self.pending_steth[source.address]
            price = self._try_steth_price()
            if pending > 0 and price is not None and price > 0:
                conv_tx = source.convertPendingRevenueToUSD(from_=random_account())
                revenue_usd = pending * price // self.price_unit
                new_cum = self.cumulative_usd[source.address] + revenue_usd
                assert (
                    StakingRevenueSource.PendingRevenueConverted(
                        stEthConverted=pending, stEthUsdPrice=price, revenueUSD=revenue_usd
                    )
                    in conv_tx.events
                )
                assert (
                    StakingRevenueSource.RevenueAdded(
                        amountUSD=revenue_usd, cumulativeRevenueUSD=new_cum
                    )
                    in conv_tx.events
                )
                self.cumulative_usd[source.address] = new_cum
                self.pending_steth[source.address] = 0

        with may_revert() as ex:
            tx = self.allocator.addRevenueSource(source, from_=self.admin)

        if at_cap:
            assert ex.value == BuybackAllocator.RevenueSourceLimitReached(maxSources=MAX_REVENUE_SOURCES)
            return "at cap"

        assert ex.value is None
        now = tx.block.timestamp
        # addRevenueSource checkpoints with the OLD source set (the new source is added afterwards).
        total_rev, reserve, delta, new_budget = self._apply_checkpoint(now)
        self._assert_checkpoint_events(tx, total_rev, reserve, delta, new_budget)

        # baseline += source.getCumulativeRevenueUSD(): the checkpoint just set the baseline to
        # total_rev (registered sources only); registration then lifts it by exactly the new source's
        # cumulative so its PAST revenue is never counted as new surplus.
        src_cumulative = self.cumulative_usd[source.address]
        self.last_total_revenue_usd += src_cumulative
        assert self.allocator.lastTotalRevenueUSD() == total_rev + src_cumulative
        self.revenue_sources.append(source)
        assert BuybackAllocator.RevenueSourceAdded(source=source.address) in tx.events
        logger.info(f"added revenue source {source.address} (pre-accrued cumulative ${src_cumulative})")

    @flow()
    def flow_remove_revenue_source(self) -> str | None:
        # Removing an unregistered source reverts.
        if random.random() < 0.1:
            ghost = StakingRevenueSource.deploy(self.oracle_router, LIDO_LOCATOR)
            with may_revert() as ex:
                self.allocator.removeRevenueSource(ghost, from_=self.admin)
            assert ex.value == BuybackAllocator.RevenueSourceNotRegistered()
            return "not registered"

        if not self.revenue_sources:
            return "no sources"

        source = random.choice(self.revenue_sources)
        tx = self.allocator.removeRevenueSource(source, from_=self.admin)
        now = tx.block.timestamp
        # removeRevenueSource checkpoints with the source STILL in the set, then subtracts its total.
        total_rev, reserve, delta, new_budget = self._apply_checkpoint(now)
        self._assert_checkpoint_events(tx, total_rev, reserve, delta, new_budget)

        self.last_total_revenue_usd -= self.cumulative_usd[source.address]
        self.revenue_sources.remove(source)
        assert BuybackAllocator.RevenueSourceRemoved(source=source.address) in tx.events
        logger.info(f"removed revenue source {source.address}")

    # --------------------------------------------------- HIGH: checkpointing setters

    @flow()
    def flow_set_surplus_share_bp(self) -> str | None:
        new_bp = random_int(0, 12000)
        invalid = new_bp == 0 or new_bp > MAX_BASIS_POINTS

        with may_revert() as ex:
            tx = self.allocator.setSurplusShareBP(new_bp, from_=self.admin)

        if invalid:
            assert ex.value == BuybackAllocator.SurplusShareBPInvalid()
            return "invalid surplus share"

        assert ex.value is None
        now = tx.block.timestamp
        # Checkpoints with the OLD surplus share, then updates it.
        total_rev, reserve, delta, new_budget = self._apply_checkpoint(now)
        self._assert_checkpoint_events(tx, total_rev, reserve, delta, new_budget)
        self.surplus_share_bp = new_bp
        assert BuybackAllocator.SurplusShareBPSet(surplusShareBP=new_bp) in tx.events

    @flow()
    def flow_set_reserve_daily_rate(self) -> None:
        new_rate = random_int(0, 10**23)
        tx = self.allocator.setReserveDailyRateUSD(new_rate, from_=self.admin)
        now = tx.block.timestamp
        # Checkpoints with the OLD reserve rate, then updates it.
        total_rev, reserve, delta, new_budget = self._apply_checkpoint(now)
        self._assert_checkpoint_events(tx, total_rev, reserve, delta, new_budget)
        self.reserve_daily_rate = new_rate
        assert BuybackAllocator.ReserveDailyRateUSDSet(reserveDailyRateUSD=new_rate) in tx.events

    # --------------------------------------------------- LOW: allocator cap setters

    @flow()
    def flow_set_daily_cap(self) -> str | None:
        new = random_int(0, min(2 * self.yearly_cap, CAP_VALUE_CEIL))
        with may_revert() as ex:
            tx = self.allocator.setDailyCapUSD(new, from_=self.admin)
        if new == 0:
            assert ex.value == BuybackAllocator.DailyCapUSDZero()
            return "zero"
        if new > self.yearly_cap:
            assert ex.value == BuybackAllocator.DailyCapExceedsYearlyCap()
            return "exceeds yearly"
        if self.min_spend_per_call > new:
            assert ex.value == BuybackAllocator.MinSpendPerCallExceedsDailyCap()
            return "below min spend"
        assert ex.value is None
        self.daily_cap = new
        assert BuybackAllocator.DailyCapUSDSet(dailyCapUSD=new) in tx.events

    @flow()
    def flow_set_yearly_cap(self) -> str | None:
        new = random_int(0, min(3 * self.daily_cap, CAP_VALUE_CEIL))
        with may_revert() as ex:
            tx = self.allocator.setYearlyCapUSD(new, from_=self.admin)
        if new == 0:
            assert ex.value == BuybackAllocator.YearlyCapUSDZero()
            return "zero"
        if self.daily_cap > new:
            assert ex.value == BuybackAllocator.DailyCapExceedsYearlyCap()
            return "below daily"
        assert ex.value is None
        self.yearly_cap = new
        assert BuybackAllocator.YearlyCapUSDSet(yearlyCapUSD=new) in tx.events

    @flow()
    def flow_set_min_spend_per_call(self) -> str | None:
        # Bias the per-call minimum to a realistic small band ($100..$10k) most of the time
        # so the allocate() release path is reachable — a huge fuzzed minimum makes every eligible
        # release skip with AllocationBelowMin (the dominant skip reason), starving the buyback
        # faucet. The full range is still fuzzed for the zero / > dailyCap invalid boundaries.
        if random.random() < 0.75:
            new = random_int(100 * E18, 10_000 * E18)
        else:
            new = random_int(0, min(2 * self.daily_cap, CAP_VALUE_CEIL))
        with may_revert() as ex:
            tx = self.allocator.setMinSpendPerCallUSD(new, from_=self.admin)
        if new == 0:
            assert ex.value == BuybackAllocator.MinSpendPerCallUSDZero()
            return "zero"
        if new > self.daily_cap:
            assert ex.value == BuybackAllocator.MinSpendPerCallExceedsDailyCap()
            return "exceeds daily"
        assert ex.value is None
        self.min_spend_per_call = new
        assert BuybackAllocator.MinSpendPerCallUSDSet(minSpendPerCallUSD=new) in tx.events

    @flow()
    def flow_set_min_steth_price(self) -> str | None:
        # No validation: any uint128 is accepted. Bias the floor to mostly sit AT/BELOW the live stETH
        # price so allocate()'s release path stays reachable (the central buyback flow). A floor above
        # the live stETH price makes allocate skip with StEthPriceBelowMin instead of releasing, so the
        # minority high-floor branch still exercises the StEthPriceBelowMin skip.
        price = self._try_steth_price()
        if price is None or price == 0:
            new = random_int(0, 100_000 * E18)
        elif random.random() < 0.8:
            new = random_int(0, price)              # floor <= price -> passes the floor check
        else:
            new = random_int(price + 1, price * 4)  # floor > price -> StEthPriceBelowMin in allocate
        tx = self.allocator.setMinStEthPriceUSD(new, from_=self.admin)
        self.min_steth_price = new
        assert BuybackAllocator.MinStEthPriceUSDSet(minStEthPriceUSD=new) in tx.events

    @flow()
    def flow_set_executor(self) -> str | None:
        if random.random() < 0.3:
            with may_revert() as ex:
                self.allocator.setExecutor(Address(0), from_=self.admin)
            assert ex.value == BuybackAllocator.ExecutorZeroAddress()
            return "zero"
        # Always (re)set to the real executor: allocate()'s release path calls onStEthAllocated on
        # it, so it must stay a contract that holds ALLOCATOR_ROLE for the allocator.
        tx = self.allocator.setExecutor(self.executor.address, from_=self.admin)
        self.alloc_executor = self.executor.address
        assert BuybackAllocator.ExecutorSet(executor=self.executor.address) in tx.events

    @flow()
    def flow_set_executor_routing(self) -> str | None:
        # Exercise the setExecutor state transition to a DIFFERENT valid executor and verify
        # allocate() actually routes the released stETH + the onStEthAllocated hook to it (not the old
        # one). Snapshot-isolated: the executor swap, the raised (non-binding) caps, and the allocate
        # (incl. its checkpoint, window rolls, and the stETH routed to alt_executor) all roll back; the
        # Python mirror is never advanced (only the cap override is restored afterwards).
        saved_daily, saved_yearly = self.daily_cap, self.yearly_cap
        # Non-binding caps (see flow_allocate_budget_bound) so a positive budget reaches the release
        # path where the routing to the new executor is observable.
        total_rev_now = sum(self.cumulative_usd[s.address] for s in self.revenue_sources)
        huge = min(2 * total_rev_now + max(self.daily_spent, self.yearly_spent) + 10**30, 2**127)
        with chain.snapshot_and_revert():
            set_tx = self.allocator.setExecutor(self.alt_executor.address, from_=self.admin)
            assert BuybackAllocator.ExecutorSet(executor=self.alt_executor.address) in set_tx.events
            self.allocator.setYearlyCapUSD(huge, from_=self.admin)
            self.allocator.setDailyCapUSD(huge, from_=self.admin)
            self.daily_cap = huge
            self.yearly_cap = huge

            caller = random_account()
            tx = self.allocator.allocate(from_=caller)
            now = tx.block.timestamp
            total_rev = sum(self.cumulative_usd[s.address] for s in self.revenue_sources)
            reserve = self._expected_reserve(now)
            delta = _trunc_div(
                (total_rev - self.last_total_revenue_usd - reserve) * self.surplus_share_bp,
                MAX_BASIS_POINTS,
            )
            available = max(self.budget_usd + delta, 0)
            status, spend_usd, spend_steth, _ = self._predict_spendable(now, available)

            if status != BuybackAllocator.AllocationStatus.Eligible:
                assert BuybackAllocator.AllocationSkipped(caller=caller.address, reason=status) in tx.events
                # Symmetric negative guard (parity with _run_allocate / the other allocate
                # flows) — a skip must NOT also emit Allocated, even on the alt-executor routing path.
                assert not any(isinstance(e, BuybackAllocator.Allocated) for e in tx.events)
                result = f"skip: {status.name}"
            else:
                # The release routes to the NEWLY-set executor: the Allocated event names it, and the
                # stETH lands there and is forwarded by ITS onStEthAllocated (treasury mode -> the whole
                # received balance to alt_stonks). alt_executor starts every flow with 0 stETH (only
                # ever funded inside this reverted snapshot), so its free balance is exactly the routed
                # amount (modulo the share round-trip), and forwarded == free when >= its min order.
                # Symmetric negative guard — a release must NOT also emit AllocationSkipped.
                assert not any(isinstance(e, BuybackAllocator.AllocationSkipped) for e in tx.events)
                assert (
                    BuybackAllocator.Allocated(
                        triggeredBy=caller.address, executor=self.alt_executor.address,
                        spendUSD=spend_usd, spendStEth=spend_steth,
                    )
                    in tx.events
                )
                alt_free = self.lido.getPooledEthByShares(self.lido.getSharesByPooledEth(spend_steth))
                alt_forwarded = alt_free if alt_free >= MIN_ALLOWED_ORDER_AMOUNT else 0
                assert (
                    BuybackExecutor.AllocationProcessed(
                        stonks=self.alt_stonks.address, freeStEth=alt_free,
                        forwardedToStonks=alt_forwarded,
                    )
                    in tx.events
                )
                result = "routed to alt executor"
        self.daily_cap = saved_daily
        self.yearly_cap = saved_yearly
        return result

    # --------------------------------------------------- LOW: executor setters

    @flow()
    def flow_set_executor_param(self) -> str | None:
        which = random_int(0, 5)

        if which == 0:
            # Fuzz invalid values (0 and >1000) for the revert path, but keep accepted values within
            # a realistic band well above the ~1 bp pool divergence so addLiquidity stays predictable.
            if random.random() < 0.3:
                new = random.choice([0, random_int(1001, 1500)])
            else:
                new = random_int(MIN_VALID_DIVERGENCE_TOLERANCE_BPS, MAX_POOL_DIVERGENCE_TOLERANCE_BPS)
            invalid = new == 0 or new > MAX_POOL_DIVERGENCE_TOLERANCE_BPS
            with may_revert() as ex:
                tx = self.executor.setPoolPriceDivergenceToleranceBps(new, from_=self.admin)
            if invalid:
                assert ex.value == BuybackExecutor.InvalidPoolPriceDivergenceTolerance(
                    poolPriceDivergenceToleranceBps=new
                )
                return "invalid div tol"
            assert ex.value is None
            assert (
                BuybackExecutor.PoolPriceDivergenceToleranceBpsSet(
                    previousPoolPriceDivergenceToleranceBps=self.exec_div_tol,
                    newPoolPriceDivergenceToleranceBps=new,
                )
                in tx.events
            )
            self.exec_div_tol = new

        elif which == 1:
            # Bias the minimum order to a realistic, fundable band (0.001..10 stETH) most of
            # the time so placeOrder stays feasible (a huge fuzzed minimum makes the Stonks balance
            # impossible to fund and starves the placement path for the rest of the sequence). The
            # two invalid boundaries (zero, >= max) are still targeted explicitly for coverage.
            r2 = random.random()
            if r2 < 0.7:
                new = random_int(10**15, 10**19)
            elif r2 < 0.85:
                new = 0
            else:
                new = random_int(self.exec_max_order, ORDER_AMOUNT_CEIL)
            invalid = new == 0 or new >= self.exec_max_order
            with may_revert() as ex:
                tx = self.executor.setMinAllowedOrderAmount(new, from_=self.admin)
            if invalid:
                assert ex.value == BuybackExecutor.InvalidOrderAmountLimits(
                    minAllowedOrderAmount=new, maxAllowedOrderAmount=self.exec_max_order
                )
                return "invalid min order"
            assert ex.value is None
            assert (
                BuybackExecutor.MinAllowedOrderAmountSet(
                    previousMinAllowedOrderAmount=self.exec_min_order, newMinAllowedOrderAmount=new
                )
                in tx.events
            )
            self.exec_min_order = new

        elif which == 2:
            # Realistic ceiling (100..10000 stETH) most of the time so the min order is not
            # forced huge by a runaway max (which then enables a huge valid min). The two invalid
            # boundaries (zero, <= min) are still targeted explicitly for coverage.
            r2 = random.random()
            if r2 < 0.7:
                new = random_int(10**20, 10**22)
            elif r2 < 0.85:
                new = 0
            else:
                new = random_int(1, self.exec_min_order)
            invalid = new == 0 or new <= self.exec_min_order
            with may_revert() as ex:
                tx = self.executor.setMaxAllowedOrderAmount(new, from_=self.admin)
            if invalid:
                assert ex.value == BuybackExecutor.InvalidOrderAmountLimits(
                    minAllowedOrderAmount=self.exec_min_order, maxAllowedOrderAmount=new
                )
                return "invalid max order"
            assert ex.value is None
            assert (
                BuybackExecutor.MaxAllowedOrderAmountSet(
                    previousMaxAllowedOrderAmount=self.exec_max_order, newMaxAllowedOrderAmount=new
                )
                in tx.events
            )
            self.exec_max_order = new

        elif which == 3:
            # Bias the minimum deposit to a realistic, clearable band ($10..$10k) most of
            # the time so addLiquidity stays feasible (a huge fuzzed minimum makes every balanced
            # deposit "below min" and starves the deposit path). The two invalid boundaries (zero,
            # >= max) are still targeted explicitly for coverage.
            r2 = random.random()
            if r2 < 0.7:
                new = random_int(10 * E18, 10_000 * E18)
            elif r2 < 0.85:
                new = 0
            else:
                new = random_int(self.exec_max_deposit, DEPOSIT_VALUE_CEIL)
            invalid = new == 0 or new >= self.exec_max_deposit
            with may_revert() as ex:
                tx = self.executor.setMinDepositValueUsd(new, from_=self.admin)
            if invalid:
                assert ex.value == BuybackExecutor.InvalidDepositValueLimits(
                    minDepositValueUsd=new, maxDepositValueUsd=self.exec_max_deposit
                )
                return "invalid min deposit"
            assert ex.value is None
            assert (
                BuybackExecutor.MinDepositValueUsdSet(
                    previousMinDepositValueUsd=self.exec_min_deposit, newMinDepositValueUsd=new
                )
                in tx.events
            )
            self.exec_min_deposit = new

        elif which == 4:
            # Realistic ceiling ($100k..$10M) most of the time so the min deposit is not
            # forced huge by a runaway max. The two invalid boundaries (zero, <= min) are still
            # targeted explicitly for coverage.
            r2 = random.random()
            if r2 < 0.7:
                new = random_int(10**23, 10**25)
            elif r2 < 0.85:
                new = 0
            else:
                new = random_int(1, self.exec_min_deposit)
            invalid = new == 0 or new <= self.exec_min_deposit
            with may_revert() as ex:
                tx = self.executor.setMaxDepositValueUsd(new, from_=self.admin)
            if invalid:
                assert ex.value == BuybackExecutor.InvalidDepositValueLimits(
                    minDepositValueUsd=self.exec_min_deposit, maxDepositValueUsd=new
                )
                return "invalid max deposit"
            assert ex.value is None
            assert (
                BuybackExecutor.MaxDepositValueUsdSet(
                    previousMaxDepositValueUsd=self.exec_max_deposit, newMaxDepositValueUsd=new
                )
                in tx.events
            )
            self.exec_max_deposit = new

        else:
            new = random_int(0, 2 * MAX_POOL_BOOTSTRAP_MIN_TVL_USD)
            invalid = new == 0 or new > MAX_POOL_BOOTSTRAP_MIN_TVL_USD
            with may_revert() as ex:
                tx = self.executor.setPoolBootstrapMinTvlUsd(new, from_=self.admin)
            if invalid:
                assert ex.value == BuybackExecutor.InvalidPoolBootstrapMinTvlUsd(
                    poolBootstrapMinTvlUsd=new
                )
                return "invalid bootstrap tvl"
            assert ex.value is None
            assert (
                BuybackExecutor.PoolBootstrapMinTvlUsdSet(
                    previousPoolBootstrapMinTvlUsd=self.exec_bootstrap_tvl,
                    newPoolBootstrapMinTvlUsd=new,
                )
                in tx.events
            )
            self.exec_bootstrap_tvl = new

    # ------------------------------------------------------------ invariants

    @invariant(period=1)
    def invariant_allocator_config(self) -> None:
        assert self.allocator.dailyCapUSD() == self.daily_cap
        assert self.allocator.yearlyCapUSD() == self.yearly_cap
        assert self.allocator.reserveDailyRateUSD() == self.reserve_daily_rate
        assert self.allocator.minStEthPriceUSD() == self.min_steth_price
        assert self.allocator.minSpendPerCallUSD() == self.min_spend_per_call
        assert self.allocator.surplusShareBP() == self.surplus_share_bp
        assert self.allocator.executor() == self.alloc_executor

    @invariant(period=1)
    def invariant_allocator_accounting(self) -> None:
        assert self.allocator.budgetUSD() == self.budget_usd
        assert self.allocator.lastTotalRevenueUSD() == self.last_total_revenue_usd
        assert self.allocator.activationTS() == self.activation_ts
        assert self.allocator.reserveAnchorTS() == self.reserve_anchor_ts
        d = self.allocator.daily()
        assert d.endTS == self.daily_end_ts and d.spentUSD == self.daily_spent
        y = self.allocator.yearly()
        assert y.endTS == self.yearly_end_ts and y.spentUSD == self.yearly_spent

    @invariant(period=1)
    def invariant_revenue_sources(self) -> None:
        for source in self.all_sources:
            assert source.pendingRevenueStEth() == self.pending_steth[source.address]
            assert source.lastReportTimestamp() == self.last_report_ts[source.address]
            assert source.getCumulativeRevenueUSD() == self.cumulative_usd[source.address]

    @invariant(period=1)
    def invariant_notifier(self) -> None:
        # The notifier's owner / authorized rebase caller are immutable post-setup, the permanent
        # observer set stays at two, and the legacy observer's call count matches the rebases driven.
        assert self.notifier.owner() == self.admin.address
        assert self.notifier.TOKEN_RATE_PROVIDER() == self.rate_provider.address
        assert self.notifier.observersLength() == self.notifier_observer_count
        assert self.noargs_observer.pushCount() == self.noargs_push_count

    @invariant(period=1)
    def invariant_executor_config(self) -> None:
        assert self.executor.poolPriceDivergenceToleranceBps() == self.exec_div_tol
        assert self.executor.minAllowedOrderAmount() == self.exec_min_order
        assert self.executor.maxAllowedOrderAmount() == self.exec_max_order
        assert self.executor.minDepositValueUsd() == self.exec_min_deposit
        assert self.executor.maxDepositValueUsd() == self.exec_max_deposit
        assert self.executor.poolBootstrapMinTvlUsd() == self.exec_bootstrap_tvl
        assert self.executor.lpModeEnabled() == self.exec_lp_mode
        assert self.executor.stonks().address == self.exec_stonks
        assert self.executor.stonksOrderDurationSeconds() == self.exec_order_duration
        assert self.executor.lastOrderAddress() == self.last_order
        assert self.executor.lastOrderValidTo() == self.last_order_valid_to

    @invariant(period=1)
    def invariant_executor_pause(self) -> None:
        assert self.executor.paused() == self.exec_paused

    @invariant(period=1)
    def invariant_stonks_not_paused(self) -> None:
        # No flow ever leaves a Stonks paused or killed: flow_stonks_pause_forwarding always undoes
        # every pause it applies, and nothing forwards killSwitch. Both instances must stay fully
        # unpaused/un-killed between flows (so order placement and signature validation are reachable).
        for stonks in (self.treasury_stonks, self.lp_stonks):
            s = IStonks(stonks.address)
            assert not s.isCreationPaused()
            assert not s.areSignaturesPaused()
            assert not s.isKilled()

    @invariant(period=1)
    def invariant_treasury_eth(self) -> None:
        assert self.treasury.balance == self.treasury_eth

    @invariant(period=1)
    def invariant_token_balances(self) -> None:
        # stETH: exact, via shares (balanceOf == getPooledEthByShares(trackedShares)).
        for acc in self._steth_accounts:
            assert ST_ETH.balanceOf(acc) == self.lido.getPooledEthByShares(self.steth_shares[acc.address])
        # The stETH held by a live (tracked, not-yet-swept) Stonks order.
        for order_addr, shares in self.order_shares.items():
            assert ST_ETH.balanceOf(Account(order_addr)) == self.lido.getPooledEthByShares(shares)
        # All other tracked tokens stay at zero (no LDO/wstETH/LP movement in this increment).
        for tok in self._other_tokens:
            for acc in self._other_accounts:
                assert tok.balanceOf(acc) == self.balances[tok.address][acc.address]

    @invariant(period=1)
    def invariant_curve_pool(self) -> None:
        # The executor is the dedicated pool's SOLE liquidity provider (no flow ever moves LP elsewhere
        # — flow_recover excludes the LP token, the divergence-gate seed is snapshot-reverted), so the
        # whole LP supply must sit on the executor. This is a strict cross-check that LP only ever
        # arrives/leaves via the executor's add/remove (independent of invariant_token_balances, which
        # only checks the executor's own balance, not that it is the entire supply).
        assert self.lp_token.totalSupply() == self.balances[self.lp_token.address][self.executor.address]
        # The pool's internal LDO reserve (balances(0), used for the divergence-gate TVL and immune to
        # token donations) must equal the LDO the executor has net-deposited — an independent,
        # pool-side check of the add/remove LDO accounting (balanced moves take no fee; LDO is a plain
        # ERC20). Cross-checks the Curve interaction beyond the executor's own token balance.
        assert self.curve_pool.balances(0) == self.pool_ldo_reserve

@chain.connect(fork=f"{os.environ['RPC_URL']}@25387530")
def test_fuzz():
    NestFuzzTest().run(100, 10_000)
