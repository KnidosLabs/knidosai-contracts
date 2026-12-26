// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../contracts/AgentVault.sol";
import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

contract MockUSDC is ERC20 {
    constructor() ERC20("Mock USDC", "USDC") {}
    function decimals() public pure override returns (uint8) { return 6; }
}

contract MultisigApprovalHygieneTest is Test {
    CustomVault vault;
    address admin = makeAddr("admin");
    address backend = makeAddr("backend");
    address treasury = makeAddr("treasury");
    address a = makeAddr("a");
    address b = makeAddr("b");
    address c = makeAddr("c");
    address d = makeAddr("d");

    function setUp() public {
        MockUSDC usdc = new MockUSDC();
        CustomVault impl = new CustomVault();
        address[] memory signers = new address[](3);
        signers[0] = a; signers[1] = b; signers[2] = c;
        bytes memory data = abi.encodeCall(
            CustomVault.initialize,
            (address(usdc), "Knidos Vault", "kUSDC", treasury, admin, backend, signers)
        );
        vault = CustomVault(payable(address(new ERC1967Proxy(address(impl), data))));
    }

    function _addD() internal {
        vm.prank(a); vault.signerChange(CustomVault.ActionType.Add, d);
        vm.prank(b); vault.signerChange(CustomVault.ActionType.Add, d);
        vm.prank(c); vault.signerChange(CustomVault.ActionType.Add, d);
        assertEq(vault.requiredApprovals(), 2);
    }

    function testSignerChangeRequestExpires() public {
        vm.prank(a);
        vault.signerChange(CustomVault.ActionType.Add, d);
        vm.warp(block.timestamp + 7 days + 1);
        // Previously this reverted "Conflicting Request parameters" forever.
        vm.prank(b);
        vault.signerChange(CustomVault.ActionType.Remove, c);
        vm.prank(a);
        vault.signerChange(CustomVault.ActionType.Remove, c);
        vm.prank(d); // not a signer; use c as third approval is not needed (required=3 initially, a+b=2)
        vm.expectRevert(bytes("Not Authorized Multisig Signer"));
        vault.signerChange(CustomVault.ActionType.Remove, c);
    }

    function testRemovedSignerCapVoteCleared() public {
        _addD();
        vm.prank(c); vault.assetsCapChange(2_000_000e6);
        vm.prank(a); vault.signerChange(CustomVault.ActionType.Remove, c);
        vm.prank(b); vault.signerChange(CustomVault.ActionType.Remove, c);
        assertFalse(vault.isMultisigSigner(c));
        // Only b's live vote remains; cap must not execute on c's stale vote.
        vm.prank(b); vault.assetsCapChange(2_000_000e6);
        assertEq(vault.totalAssetsCap(), 1_000_000e6);
        vm.prank(a); vault.assetsCapChange(2_000_000e6);
        assertEq(vault.totalAssetsCap(), 2_000_000e6);
    }

    function testSingleSignerCannotResetCapApprovals() public {
        _addD();
        vm.prank(a); vault.assetsCapChange(2_000_000e6);
        vm.prank(b);
        vm.expectRevert(bytes("Conflicting Request parameters"));
        vault.assetsCapChange(3_000_000e6);
        (, uint256 count) = vault.capChangeRequest();
        assertEq(count, 1);
    }

    function testCapRequestExpires() public {
        _addD();
        vm.prank(a); vault.assetsCapChange(2_000_000e6);
        vm.warp(block.timestamp + 7 days + 1);
        vm.prank(b); vault.assetsCapChange(3_000_000e6);
        vm.prank(a); vault.assetsCapChange(3_000_000e6);
        assertEq(vault.totalAssetsCap(), 3_000_000e6);
    }
}
