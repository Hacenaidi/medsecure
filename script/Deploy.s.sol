// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import "forge-std/Script.sol";
import {MedSecure_Securise} from "../src/MedSecure_Securise.sol";

/// Déploiement local/testnet UNIQUEMENT : forge script script/Deploy.s.sol --rpc-url <url> --broadcast
contract Deploy is Script {
    function run() external {
        vm.startBroadcast();
        new MedSecure_Securise();
        vm.stopBroadcast();
    }
}
