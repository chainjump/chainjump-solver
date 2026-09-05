// SPDX-License-Identifier: GPL-3.0-only
pragma solidity 0.8.35;

import { Test } from "forge-std/Test.sol";
import { EthXmrIntentSwap, ISP1Verifier } from "chainjump/contracts/src/EthXmrIntentSwap.sol";

contract StrictSolverVerifier is ISP1Verifier {
    bytes32 public immutable expectedVkey;
    bytes32 public expectedPublicValuesHash;
    bytes32 public expectedProofHash;

    error UnexpectedVerificationInput();

    constructor(bytes32 vkey) {
        expectedVkey = vkey;
    }

    function expect(bytes memory publicValues, bytes memory proof) external {
        expectedPublicValuesHash = keccak256(publicValues);
        expectedProofHash = keccak256(proof);
    }

    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proof)
        external
        view
    {
        if (
            programVKey != expectedVkey || keccak256(publicValues) != expectedPublicValuesHash
                || keccak256(proof) != expectedProofHash
        ) revert UnexpectedVerificationInput();
    }
}

contract SolverBlockchainTest is Test {
    bytes32 internal constant VKEY =
        0x001b23c8e36754d79a501db878ef6c9e79ed97901e108b243d3564550a0bee1d;
    bytes32 internal constant OUTPUT_KEY = bytes32(uint256(0x3333));
    bytes4 internal constant ROUTE = 0x4388a21c;
    address internal constant USER = address(0xA11CE);
    address internal constant SOLVER = address(0xB0B);
    address internal constant RELAYER = address(0xCA11);

    StrictSolverVerifier internal verifier;
    EthXmrIntentSwap internal swap;

    function setUp() public {
        verifier = new StrictSolverVerifier(VKEY);
        swap = new EthXmrIntentSwap(address(verifier), VKEY, 1000, 60, 600, 7200);
        vm.deal(USER, 100 ether);
        vm.deal(SOLVER, 100 ether);
    }

    function testSolverCalldataSettlesAgainstActualProductionContract() public {
        (bytes32 swapId, bytes memory recipient) = _create();
        uint64 quote = 1_234_567_890_123;
        uint256 bond = 1 ether;
        bytes memory bidCalldata = abi.encodeCall(EthXmrIntentSwap.placeBid, (swapId, quote));
        // Safe: abi.encodeCall always prefixes at least four bytes with this selector.
        // forge-lint: disable-next-line(unsafe-typecast)
        assertEq(bytes4(bidCalldata), EthXmrIntentSwap.placeBid.selector);

        vm.prank(SOLVER);
        (bool bidSuccess,) = address(swap).call{ value: bond }(bidCalldata);
        assertTrue(bidSuccess);
        EthXmrIntentSwap.LiveSwap memory live = swap.getSwap(swapId);
        assertEq(live.bestSolver, SOLVER);
        assertEq(live.bestXmrAmount, quote);

        vm.warp(live.auctionEndTimestamp);
        bytes32 txid = keccak256("one-distinct-monero-payment");
        bytes memory proof = abi.encodePacked(ROUTE, bytes32(uint256(7)));
        verifier.expect(
            abi.encode(swapId, recipient, quote, uint64(4_000_001), uint128(1), txid, OUTPUT_KEY),
            proof
        );
        bytes memory settlementCalldata =
            abi.encodeCall(EthXmrIntentSwap.settle, (swapId, txid, OUTPUT_KEY, proof));
        // Safe: abi.encodeCall always prefixes at least four bytes with this selector.
        // forge-lint: disable-next-line(unsafe-typecast)
        assertEq(bytes4(settlementCalldata), EthXmrIntentSwap.settle.selector);

        uint256 before = SOLVER.balance;
        vm.prank(RELAYER);
        (bool settlementSuccess,) = address(swap).call(settlementCalldata);
        assertTrue(settlementSuccess);
        assertEq(SOLVER.balance - before, 11 ether);
        assertTrue(swap.usedTxid(txid));
        assertTrue(swap.usedOutputKey(keccak256(abi.encode(recipient, OUTPUT_KEY))));
        assertEq(address(swap).balance, 0);
        vm.expectRevert(EthXmrIntentSwap.SwapNotFound.selector);
        swap.getSwap(swapId);
    }

    function testProofCannotBeReboundToDifferentTxid() public {
        (bytes32 swapId, bytes memory recipient) = _create();
        uint64 quote = 2_000_000_000_000;
        vm.prank(SOLVER);
        swap.placeBid{ value: 1 ether }(swapId, quote);
        EthXmrIntentSwap.LiveSwap memory live = swap.getSwap(swapId);
        vm.warp(live.auctionEndTimestamp);

        bytes32 provenTxid = keccak256("proven");
        bytes32 substitutedTxid = keccak256("substituted");
        bytes memory proof = abi.encodePacked(ROUTE, bytes32(uint256(9)));
        verifier.expect(
            abi.encode(
                swapId, recipient, quote, uint64(4_000_001), uint128(1), provenTxid, OUTPUT_KEY
            ),
            proof
        );
        vm.expectRevert(EthXmrIntentSwap.ProofVerificationFailed.selector);
        swap.settle(swapId, substitutedTxid, OUTPUT_KEY, proof);
        assertFalse(swap.usedTxid(provenTxid));
        assertFalse(swap.usedTxid(substitutedTxid));
        assertEq(swap.getSwap(swapId).bestSolver, SOLVER);
    }

    function testDeadlineBoundaryMatchesSolverSafetyModel() public {
        (bytes32 swapId,) = _create();
        vm.prank(SOLVER);
        swap.placeBid{ value: 1 ether }(swapId, 1_500_000_000_000);
        EthXmrIntentSwap.LiveSwap memory live = swap.getSwap(swapId);
        vm.warp(live.deadlineTimestamp);

        bytes memory proof = abi.encodePacked(ROUTE, bytes32(uint256(1)));
        vm.expectRevert(EthXmrIntentSwap.SettlementDeadlineReached.selector);
        swap.settle(swapId, keccak256("too-late"), OUTPUT_KEY, proof);

        uint256 before = USER.balance;
        swap.expire(swapId);
        assertEq(USER.balance - before, 11 ether);
    }

    function testSettlementSucceedsAtLastPermittedTimestamp() public {
        (bytes32 swapId, bytes memory recipient) = _create();
        uint64 quote = 1_700_000_000_000;
        vm.prank(SOLVER);
        swap.placeBid{ value: 1 ether }(swapId, quote);
        EthXmrIntentSwap.LiveSwap memory live = swap.getSwap(swapId);
        vm.warp(live.deadlineTimestamp - 1);

        bytes32 txid = keccak256("deadline-minus-one");
        bytes memory proof = abi.encodePacked(ROUTE, bytes32(uint256(11)));
        verifier.expect(
            abi.encode(swapId, recipient, quote, uint64(4_000_001), uint128(1), txid, OUTPUT_KEY),
            proof
        );
        swap.settle(swapId, txid, OUTPUT_KEY, proof);
        assertTrue(swap.usedTxid(txid));
        assertTrue(swap.usedOutputKey(keccak256(abi.encode(recipient, OUTPUT_KEY))));
    }

    function testWrongProofRoutePreservesLiveState() public {
        (bytes32 swapId,) = _create();
        uint64 quote = 1_800_000_000_000;
        vm.prank(SOLVER);
        swap.placeBid{ value: 1 ether }(swapId, quote);
        EthXmrIntentSwap.LiveSwap memory live = swap.getSwap(swapId);
        vm.warp(live.auctionEndTimestamp);

        bytes32 txid = keccak256("wrong-route");
        bytes memory proof = abi.encodePacked(bytes4(0xdeadbeef), bytes32(uint256(12)));
        vm.expectRevert(EthXmrIntentSwap.ProofVerificationFailed.selector);
        swap.settle(swapId, txid, OUTPUT_KEY, proof);
        assertFalse(swap.usedTxid(txid));
        assertEq(swap.getSwap(swapId).bestSolver, SOLVER);
    }

    function testOnePaymentTxidCannotSettleTwoSwaps() public {
        (bytes32 first, bytes memory firstRecipient) = _create();
        (bytes32 second,) = _create();
        uint64 firstQuote = 1_900_000_000_000;
        uint64 secondQuote = 2_000_000_000_000;
        vm.startPrank(SOLVER);
        swap.placeBid{ value: 1 ether }(first, firstQuote);
        swap.placeBid{ value: 1 ether }(second, secondQuote);
        vm.stopPrank();
        vm.warp(swap.getSwap(first).auctionEndTimestamp);

        bytes32 txid = keccak256("single-use-payment");
        bytes memory proof = abi.encodePacked(ROUTE, bytes32(uint256(13)));
        verifier.expect(
            abi.encode(
                first, firstRecipient, firstQuote, uint64(4_000_001), uint128(1), txid, OUTPUT_KEY
            ),
            proof
        );
        swap.settle(first, txid, OUTPUT_KEY, proof);

        vm.expectRevert(EthXmrIntentSwap.TransactionAlreadyUsed.selector);
        swap.settle(second, txid, OUTPUT_KEY, proof);
        assertEq(swap.getSwap(second).bestSolver, SOLVER);
    }

    function testPublicValuesFixtureIsExactStandardAbi() public view {
        bytes memory fixture =
            vm.parseBytes(vm.readLine("contracts/test/fixtures/public-values.hex"));
        bytes memory addressBytes = new bytes(95);
        for (uint256 i; i < addressBytes.length; ++i) {
            addressBytes[i] = "A";
        }
        bytes memory encoded = abi.encode(
            bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111)),
            addressBytes,
            uint64(0x0102030405060708),
            uint64(0x1112131415161718),
            uint128(0x01020304050607081112131415161718),
            bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222)),
            bytes32(uint256(0x3333333333333333333333333333333333333333333333333333333333333333))
        );
        assertEq(encoded, fixture);
        assertEq(encoded.length, 352);
    }

    function _create() internal returns (bytes32 swapId, bytes memory recipient) {
        recipient = new bytes(95);
        for (uint256 i; i < recipient.length; ++i) {
            recipient[i] = "A";
        }
        vm.prank(USER);
        swapId = swap.createIntent{ value: 10 ether }(
            recipient, 1_000_000_000_000, 4_000_001, 1, 7200
        );
    }
}
