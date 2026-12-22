// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0;
// Stub MINIMAL de forge-std (mêmes signatures) — sert uniquement à vérifier que les tests COMPILENT sans Foundry.
interface Vm {
    struct Log { bytes32[] topics; bytes data; address emitter; }
    function prank(address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function expectRevert() external;
    function expectRevert(bytes4) external;
    function expectRevert(bytes calldata) external;
    function expectEmit(bool,bool,bool,bool) external;
    function load(address,bytes32) external view returns (bytes32);
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function assume(bool) external pure;
}
contract Test {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    function makeAddr(string memory) internal pure virtual returns (address) { return address(0); }
    function bound(uint256 x, uint256, uint256) internal pure virtual returns (uint256) { return x; }
    function assertTrue(bool) internal pure virtual {}
    function assertTrue(bool, string memory) internal pure virtual {}
    function assertFalse(bool) internal pure virtual {}
    function assertFalse(bool, string memory) internal pure virtual {}
    function assertEq(uint256, uint256) internal pure virtual {}
    function assertEq(uint256, uint256, string memory) internal pure virtual {}
    function assertEq(int256, int256) internal pure virtual {}
    function assertEq(address, address) internal pure virtual {}
    function assertEq(address, address, string memory) internal pure virtual {}
    function assertEq(bytes32, bytes32) internal pure virtual {}
    function assertEq(bytes32, bytes32, string memory) internal pure virtual {}
    function assertEq(string memory, string memory) internal pure virtual {}
    function assertEq(string memory, string memory, string memory) internal pure virtual {}
    function assertEq(bool, bool) internal pure virtual {}
}
