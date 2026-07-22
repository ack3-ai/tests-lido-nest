# Deployment verification for the Lido NEST buyback (Stonks) system + two Lido core contracts,
# per scope.md. Forks mainnet just before the deploy, replays the 8-tx deployment, and compares
# each contract against the live chain (address + executable bytecode + configuration).
#
#   wake --config wake-deployment-verification.toml up pytypes
#   wake --config wake-deployment-verification.toml test tests/test_nest_deployment.py

import os
from typing import Type, TypeVar

import wake.deployment
from wake.testing import *

from pytypes.stonks.contracts.factories.StonksFactory import StonksFactory
from pytypes.stonks.contracts.Order import Order
from pytypes.stonks.contracts.Stonks import Stonks
from pytypes.stonks.contracts.automatedbuybacks.revenue.StakingRevenueSource import StakingRevenueSource
from pytypes.stonks.contracts.automatedbuybacks.BuybackExecutor import BuybackExecutor
from pytypes.stonks.contracts.automatedbuybacks.BuybackAllocator import BuybackAllocator
from pytypes.core.contracts._0_8_9.TokenRateNotifier import TokenRateNotifier
from pytypes.core.contracts._0_8_9.LidoLocator import LidoLocator

C = TypeVar("C", bound=Account)  # lets same()'s `cls` arg type its return

FORK_BLOCK = 25_544_881
DEPLOYER = Address("0xc0d0b847f3e0cb87c68ed02208c01aa83b1800e2")

# constructor inputs — pre-existing addresses (already have code on the fork)
ADMIN = Address("0x2e59A20f205bB85a89C53f1936454680651E618e")
AGENT = Address("0x3e40D73EB977Dc6a537aF587D48316feE66E9C8c")           # Lido DAO Agent / treasury
COW_SETTLEMENT = Address("0x9008D19f58AAbD9eD0D60971565AA8510560ab41")  # CoW GPv2Settlement
COW_RELAYER = Address("0xC92E8bdf79f0507f65a392b0ab4667716BFE0110")     # CoW VaultRelayer
ORACLE_ROUTER = Address("0x79ef3a538200Fe4981D67E7e886bfb36D4Cb5a31")
CURRENT_LOCATOR = Address("0xC1d0b3DE6792Bf6b4b37EccdcC24e45978Cfd2Eb")  # current LidoLocator proxy
WSTETH = Address("0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0")
STETH = Address("0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84")
LDO = Address("0x5A98FcBEA516Cf06857215779Fd812CA3beF1B32")
CURVE_POOL = Address("0xD7f1dA0a28E39dd0dB70E6Acdc2B49846AD22760")       # Curve LDO/wstETH TwocryptoNG
AMOUNT_CONVERTER = Address("0x70da04c5d0f325f5af1426de6672bf2424b4593d")
ACCOUNTING = Address("0x23ED611be0e1a820978875C0122F92260804cdDf")

# live deployed addresses to verify
A_STONKS_FACTORY = Address("0x632C0CCDca849eeD780FC685BBa9AbC3c7407Cb2")
A_ORDER_SAMPLE = Address("0x2569633AdB492ca9327cb7433277aa7c68D69e28")
A_STAKING_REVENUE = Address("0x6220212a33a87Ed7Cc386B67eB2c393974F28C38")
A_BUYBACK_EXECUTOR = Address("0x6c213ca5A10Cc26548C742229569B4AeD2A9C9B7")
A_STONKS_LP = Address("0x8c595aA4AEc6F42B9e7D77F83179768D37CE3042")
A_STONKS_TREASURY = Address("0xb368586CB980895E51e1D82102E63b3F69d3F151")
A_BUYBACK_ALLOCATOR = Address("0xAA568141c051f2D1132b110f8391F18D48E8D889")
A_TOKEN_RATE_NOTIFIER = Address("0xbe05d12Fd10919F1881125006523452F6aFF791b")
A_LIDO_LOCATOR = Address("0xF2Ffb952e129a63F0614Ff87126E1d4a494A2313")

LOCATOR_CONFIG = LidoLocator.Config(
    accountingOracle=Address("0x852deD011285fe67063a08005c71a85690503Cee"),
    depositSecurityModule=Address("0xF573E9E3de1f86B085417ab294f56E7920B4e9Be"),
    elRewardsVault=Address("0x388C818CA8B9251b393131C08a736A67ccB19297"),
    lido=STETH,
    oracleReportSanityChecker=Address("0x147f8d3cf3004FAf9Bf94E88B54b6C06De507be9"),
    postTokenRebaseReceiver=A_TOKEN_RATE_NOTIFIER,  # new TokenRateNotifier
    burner=Address("0xE76c52750019b80B43E36DF30bf4060EB73F573a"),
    stakingRouter=Address("0xFdDf38947aFB03C621C71b06C9C70bce73f12999"),
    treasury=AGENT,
    validatorsExitBusOracle=Address("0x0De4Ea0184c2ad0BacA7183356Aea5B8d5Bf5c6e"),
    withdrawalQueue=Address("0x889edC2eDab5f40e902b864aD4d7AdE8E412F9B1"),
    withdrawalVault=Address("0xB9D7934878B5FB9610B3fE8A5e441e8fad7E293f"),
    oracleDaemonConfig=Address("0xbf05A929c3D7885a6aeAd833a992dA6E5ac23b09"),
    validatorExitDelayVerifier=Address("0xbDb567672c867DB533119C2dcD4FB9d8b44EC82f"),
    triggerableWithdrawalsGateway=Address("0xDC00116a0D3E064427dA2600449cfD2566B3037B"),
    consolidationGateway=Address("0x17be979344f2c2cC806229a532D92f8742C10462"),
    accounting=ACCOUNTING,
    predepositGuarantee=Address("0xF4bF42c6D6A0E38825785048124DBAD6c9eaaac3"),
    wstETH=WSTETH,
    vaultHub=Address("0x1d201BE093d847f6446530Efb0E8Fb426d176709"),
    vaultFactory=Address("0x02Ca7772FF14a9F6c1a08aF385aA96bb1b34175A"),
    lazyOracle=Address("0x5DB427080200c235F2Ae8Cd17A7be87921f7AD6c"),
    operatorGrid=Address("0xC69685E89Cefc327b43B7234AC646451B27c544d"),
    topUpGateway=Address("0x3FC2C71579D80790Aaa3fc7Be8B66ac39dC57374"),
)

_META_MAGIC = b"\xa2\x64ipfsX"


def split_metadata(code: bytes) -> "tuple[bytes, list[bytes]]":
    """Split runtime bytecode into (executable, [metadata sections]).

    A section is separated only when its self-describing 2-byte CBOR length validates, so
    executable bytes are never touched. Factories carry several sections; leaves carry one.
    """
    exe, metas, i = bytearray(), [], 0
    while i < len(code):
        j = code.find(_META_MAGIC, i)
        if j < 0:
            exe += code[i:]
            break
        clen = 17 + code[j + len(_META_MAGIC)]  # a2 64 ipfs 58 <hlen> <hash> 64 solc 43 <3 ver>
        end = j + clen + 2                       # + 2-byte length marker
        if end <= len(code) and int.from_bytes(code[j + clen : j + clen + 2], "big") == clen:
            exe += code[i:j]
            metas.append(bytes(code[j:end]))
            i = end
        else:
            exe += code[i : j + 1]
            i = j + 1
    return bytes(exe), metas


def solc_versions(metas: "list[bytes]") -> "list[bytes]":
    return [m[-5:-2] for m in metas]


RPC = os.environ["RPC_URL"]
pre_chain = Chain()
post_chain = wake.deployment.Chain()


@pre_chain.connect(fork=f"{RPC}@{FORK_BLOCK}")
@post_chain.connect(RPC)
def test_deployment():
    def same(label: str, replayed: Account, live_addr: Address, cls: Type[C]) -> C:
        live = cls(live_addr, chain=post_chain)
        assert replayed.address == live.address, f"{label}: address {replayed.address} != {live.address}"
        exe_r, meta_r = split_metadata(replayed.code)
        exe_l, meta_l = split_metadata(live.code)
        assert exe_r == exe_l, f"{label}: executable bytecode mismatch"
        assert len(meta_r) == len(meta_l), f"{label}: metadata section count differs"
        assert solc_versions(meta_r) == solc_versions(meta_l), f"{label}: compiler version differs"
        print(f"  ok  {label:22} {live.address}  (stripped {len(meta_l)} metadata section{'s' if len(meta_l) > 1 else ''})")
        return live

    pre_chain.default_tx_account = Account(DEPLOYER, chain=pre_chain)
    post_chain.default_call_account = Account(DEPLOYER, chain=post_chain)

    print("verifying NEST deployment:")

    # n0  StonksFactory (ctor also deploys the Order sample)
    factory = StonksFactory.deploy(ADMIN, AGENT, COW_SETTLEMENT, COW_RELAYER, chain=pre_chain)
    factory2 = same("StonksFactory", factory, A_STONKS_FACTORY, StonksFactory)
    order = Order(factory.ORDER_SAMPLE(), chain=pre_chain)
    order2 = same("Order (sample)", order, A_ORDER_SAMPLE, Order)

    # n1  StakingRevenueSource
    staking_rev = StakingRevenueSource.deploy(ORACLE_ROUTER, CURRENT_LOCATOR, chain=pre_chain)
    staking_rev2 = same("StakingRevenueSource", staking_rev, A_STAKING_REVENUE, StakingRevenueSource)

    # n2  BuybackExecutor
    executor = BuybackExecutor.deploy(
        BuybackExecutor.InitParams(
            admin=ADMIN,
            treasury=AGENT,
            wstEth=WSTETH,
            ldo=LDO,
            oracleRouter=ORACLE_ROUTER,
            curvePoolAndToken=CURVE_POOL,
            poolPriceDivergenceToleranceBps=200,
            minAllowedOrderAmount=1 * 10**18,
            maxAllowedOrderAmount=20 * 10**18,
            minDepositValueUsd=1_000 * 10**18,
            maxDepositValueUsd=50_000 * 10**18,
            poolBootstrapMinTvlUsd=250_000 * 10**18,
        ),
        chain=pre_chain,
    )
    executor2 = same("BuybackExecutor", executor, A_BUYBACK_EXECUTOR, BuybackExecutor)

    # n3  Stonks — LP mode (receiver = BuybackExecutor)
    tx_lp = factory.deployStonks(
        A_BUYBACK_EXECUTOR, STETH, LDO, AMOUNT_CONVERTER, 1800, 110, 550, 1000, True, A_BUYBACK_EXECUTOR
    )
    stonks_lp = Stonks(tx_lp.return_value, chain=pre_chain)
    stonks_lp2 = same("Stonks (LP)", stonks_lp, A_STONKS_LP, Stonks)

    # n4  Stonks — Treasury mode (receiver = Agent)
    tx_tr = factory.deployStonks(
        A_BUYBACK_EXECUTOR, STETH, LDO, AMOUNT_CONVERTER, 1800, 110, 550, 1000, True, AGENT
    )
    stonks_tr = Stonks(tx_tr.return_value, chain=pre_chain)
    stonks_tr2 = same("Stonks (Treasury)", stonks_tr, A_STONKS_TREASURY, Stonks)

    # n5  BuybackAllocator
    allocator = BuybackAllocator.deploy(
        BuybackAllocator.ConstructorParams(
            admin=ADMIN,
            treasury=AGENT,
            stEth=STETH,
            oracleRouter=ORACLE_ROUTER,
            executor=A_BUYBACK_EXECUTOR,
            dailyCapUSD=50_000 * 10**18,
            yearlyCapUSD=10_000_000 * 10**18,
            reserveDailyRateUSD=109_589 * 10**18,
            minStEthPriceUSD=0,
            minSpendPerCallUSD=1_000 * 10**18,
            surplusShareBP=5000,
            revenueSources=[A_STAKING_REVENUE],
        ),
        chain=pre_chain,
    )
    allocator2 = same("BuybackAllocator", allocator, A_BUYBACK_ALLOCATOR, BuybackAllocator)

    # n6  TokenRateNotifier
    notifier = TokenRateNotifier.deploy(AGENT, ACCOUNTING, chain=pre_chain)
    notifier2 = same("TokenRateNotifier", notifier, A_TOKEN_RATE_NOTIFIER, TokenRateNotifier)

    # n7  LidoLocator (new implementation)
    locator = LidoLocator.deploy(LOCATOR_CONFIG, chain=pre_chain)
    locator2 = same("LidoLocator", locator, A_LIDO_LOCATOR, LidoLocator)

    print("checking live configuration:")

    assert factory2.ADMIN() == ADMIN
    assert factory2.AGENT() == AGENT
    assert factory2.ORDER_SAMPLE() == A_ORDER_SAMPLE
    assert order2.RELAYER() == COW_RELAYER

    for label, s2, receiver in (("LP", stonks_lp2, A_BUYBACK_EXECUTOR), ("Treasury", stonks_tr2, AGENT)):
        assert s2.TOKEN_FROM() == STETH, label
        assert s2.TOKEN_TO() == LDO, label
        assert s2.AMOUNT_CONVERTER() == AMOUNT_CONVERTER, label
        assert s2.ORDER_SAMPLE() == A_ORDER_SAMPLE, label
        assert s2.ORDER_DURATION_IN_SECONDS() == 1800, label
        assert s2.MARGIN_IN_BASIS_POINTS() == 110, label
        assert s2.PRICE_TOLERANCE_IN_BASIS_POINTS() == 550, label
        assert s2.MAX_IMPROVEMENT_IN_BASIS_POINTS() == 1000, label
        assert s2.ALLOW_PARTIAL_FILL() is True, label
        assert s2.RECEIVER() == receiver, label
        assert s2.manager() == A_BUYBACK_EXECUTOR, label

    assert staking_rev2.ORACLE_ROUTER().address == ORACLE_ROUTER
    assert staking_rev2.LIDO_LOCATOR().address == CURRENT_LOCATOR

    assert executor2.WSTETH().address == WSTETH
    assert executor2.LDO().address == LDO
    assert executor2.STETH().address == STETH
    assert executor2.ORACLE_ROUTER().address == ORACLE_ROUTER
    assert executor2.CURVE_POOL_AND_TOKEN().address == CURVE_POOL

    assert allocator2.STETH().address == STETH
    assert allocator2.ORACLE_ROUTER().address == ORACLE_ROUTER

    # DEFAULT_ADMIN_ROLE = Aragon Voting (LIP-36)
    assert executor2.hasRole(executor2.DEFAULT_ADMIN_ROLE(), ADMIN)
    assert allocator2.hasRole(allocator2.DEFAULT_ADMIN_ROLE(), ADMIN)

    assert notifier2.TOKEN_RATE_PROVIDER() == ACCOUNTING
    assert notifier2.owner() == AGENT

    assert locator2.postTokenRebaseReceiver() == A_TOKEN_RATE_NOTIFIER
    assert locator2.lido() == STETH
    assert locator2.accounting() == ACCOUNTING
    assert locator2.treasury() == AGENT
    assert locator2.wstETH() == WSTETH

    print("all 9 contracts verified: bytecode + address + configuration match.")
