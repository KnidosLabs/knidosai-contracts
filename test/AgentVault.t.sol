// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {CustomVault} from "../contracts/AgentVault.sol";

contract MockUSDC is ERC20 {
    constructor() ERC20("Mock USDC", "USDC") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract AgentVaultPendingWithdrawalTest is Test {
    MockUSDC internal usdc;
    CustomVault internal vault;

    address internal admin = makeAddr("admin");
    address internal backend = makeAddr("backend");
    address internal treasury = makeAddr("treasury");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    uint256 internal constant CAP = 1_000_000 * 1e6;

    function setUp() public {
        usdc = new MockUSDC();
        CustomVault impl = new CustomVault();
        address[] memory signers = new address[](2);
        signers[0] = admin;
        signers[1] = backend;
        bytes memory initData = abi.encodeCall(
            CustomVault.initialize, (address(usdc), "Knidos Vault", "kVAULT", treasury, admin, backend, signers)
        );
        vault = CustomVault(payable(address(new ERC1967Proxy(address(impl), initData))));

        // Keep the exchange rate "up to date" for the whole test.
        vm.prank(admin);
        vault.setExchangeRateExpireInterval(365 days);
    }

    function _deposit(address user, uint256 assets) internal returns (uint256 shares) {
        usdc.mint(user, assets);
        vm.startPrank(user);
        usdc.approve(address(vault), assets);
        shares = vault.deposit(assets, user);
        vm.stopPrank();
    }

    /// Regression (issue #1, impact 1): assets reserved for a pending
    /// withdrawal are still custodied by the vault, so they must keep
    /// counting against totalAssetsCap until claimed.
    function test_PendingWithdrawalStillCountsAgainstCap() public {
        uint256 shares = _deposit(alice, CAP);
        assertEq(vault.totalAssets(), CAP);
        assertEq(vault.maxDeposit(bob), 0);

        vm.prank(alice);
        vault.requestWithdrawal(shares, alice);

        // Shares are burned, but the vault still holds/owes the full CAP.
        assertEq(vault.totalSupply(), 0);
        assertEq(usdc.balanceOf(address(vault)), CAP);
        assertEq(vault.maxDeposit(bob), 0, "pending withdrawal must not free cap room");
        assertEq(vault.maxMint(bob), 0);

        usdc.mint(bob, CAP);
        vm.startPrank(bob);
        usdc.approve(address(vault), CAP);
        vm.expectRevert(bytes("Vault Cap Reached"));
        vault.deposit(CAP, bob);
        vm.stopPrank();
    }

    /// After the pending withdrawal is claimed, the cap room frees up again.
    function test_CapRoomFreesAfterClaim() public {
        uint256 shares = _deposit(alice, CAP);
        vm.prank(alice);
        uint256 requestId = vault.requestWithdrawal(shares, alice);

        vm.warp(block.timestamp + vault.redemptionPeriod());
        vm.prank(alice);
        vault.claimWithdrawal(requestId);

        assertEq(usdc.balanceOf(alice), CAP);
        assertEq(vault.maxDeposit(bob), CAP);
        _deposit(bob, CAP);
        assertEq(vault.totalAssets(), CAP);
    }

    /// Regression (issue #1, impact 2): the performance fee owed to the
    /// treasury must be reserved, so protocolWithdraw cannot take it and
    /// brick the user's claim.
    function test_PerformanceFeeIsReservedFromProtocolWithdraw() public {
        uint256 shares = _deposit(alice, 100 * 1e6);

        // Strategy doubles the money: rate 1.0 -> 2.0, vault holds 200.
        usdc.mint(address(vault), 100 * 1e6);
        vm.prank(backend);
        vault.setExchangeRate(2e18);

        vm.prank(alice);
        uint256 requestId = vault.requestWithdrawal(shares, alice);

        CustomVault.WithdrawalRequest memory req = vault.getWithdrawalRequest(requestId);
        assertEq(req.assets, 180 * 1e6);
        assertEq(req.fee, 20 * 1e6);
        assertEq(vault.totalWithdrawingFees(), 20 * 1e6);

        // Nothing is available: 200 balance - 180 user - 20 fee = 0.
        vm.prank(backend);
        vm.expectRevert(bytes("Insufficient available balance to protocol withdraw."));
        vault.protocolWithdraw(address(usdc), 20 * 1e6, backend);

        vm.warp(block.timestamp + vault.redemptionPeriod());
        vm.prank(alice);
        vault.claimWithdrawal(requestId);

        assertEq(usdc.balanceOf(alice), 180 * 1e6);
        assertEq(usdc.balanceOf(treasury), 20 * 1e6);
        assertEq(vault.totalWithdrawingAssets(), 0);
        assertEq(vault.totalWithdrawingFees(), 0);
    }

    /// protocolWithdraw of a *different* token must not be blocked by the
    /// vault-asset withdrawal reserve.
    function test_ProtocolWithdrawOtherTokenIgnoresReserve() public {
        uint256 shares = _deposit(alice, CAP);
        vm.prank(alice);
        vault.requestWithdrawal(shares, alice);

        MockUSDC other = new MockUSDC();
        other.mint(address(vault), 50 * 1e6);

        vm.prank(backend);
        vault.protocolWithdraw(address(other), 50 * 1e6, backend);
        assertEq(other.balanceOf(backend), 50 * 1e6);
    }
}
