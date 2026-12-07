// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title TrustGateEscrow8183V2
 * @notice Non-Custodial ERC-8183 Agentic Commerce Escrow with 2-of-3 Evaluator Quorum,
 *         48-Hour Evaluator Rotation Timelock, Buyer Dispute Escalation & Deadman Switch.
 * @dev Governance & Security Upgrades over v1 (0xd4f77bf843b3c359b233aca46d7ff6604cbd0a5e):
 *      1. 2-of-3 Independent Evaluator Quorum:
 *         - High-ticket orders (>= highTicketQuorumThresholdUsdc, default $50 USDC) OR any
 *           buyer-disputed order require 2 distinct evaluators out of 3 to reach consensus
 *           before funds settle or refund. No single compromised key can settle disputed/high-value jobs.
 *      2. 48-Hour Mandatory Rotation Timelock:
 *         - `proposeEvaluatorRotation(slot, newEvaluator)` enforces a 48h public notice delay
 *           before `executeEvaluatorRotation(slot)` can take effect (cancellable by owner).
 *      3. Zero-Custody Invariant & Deadman Switch:
 *         - Evaluators NEVER receive user funds; owner has ZERO withdrawal function over job funds.
 *         - After `expiresAt`, anyone can call `claimTimeoutRefund(jobId)` to return 100% USDC to buyer.
 */

interface IERC20MinimalV2 {
    function transferFrom(address sender, address recipient, uint256 amount) external returns (bool);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract TrustGateEscrow8183V2 {
    enum JobState {
        None,
        Funded,
        Submitted,
        Disputed,
        SettledApproved,
        RefundedRejected,
        RefundedExpired
    }

    struct Job {
        address buyer;
        address provider;
        uint256 usdcAmount;
        uint256 feeAmount;
        uint64 expiresAt;
        bytes32 deliverableHash;
        bytes32 auditAttestation;
        uint8 requiredApprovals;
        uint8 approveVotes;
        uint8 rejectVotes;
        JobState state;
    }

    struct PendingRotation {
        address proposedEvaluator;
        uint64 executeAfter;
        bool active;
    }

    uint64 public constant ROTATION_TIMELOCK_SECONDS = 48 hours; // 172,800 seconds
    uint8 public constant QUORUM_THRESHOLD = 2;                  // 2-of-3 consensus

    IERC20MinimalV2 public immutable usdc;
    address public owner;
    address public treasury;
    address[3] public evaluators;

    uint256 public minOrderUsdc = 500_000;                      // 0.50 USDC
    uint256 public highTicketQuorumThresholdUsdc = 50_000_000;  // 50.00 USDC triggers automatic 2-of-3 quorum
    uint256 public standardFeeBps = 150;                        // 1.50% (< 10 USDC)
    uint256 public volumeDiscountThresholdUsdc = 10_000_000;    // 10.00 USDC
    uint256 public discountedFeeBps = 100;                      // 1.00% (>= 10 USDC)
    uint256 public minFeeUsdc = 20_000;                         // 0.02 USDC
    uint256 public maxOrderCapUsdc = 500_000_000;               // 500.00 USDC

    uint256 private _unlocked = 1;
    mapping(bytes32 => Job) public jobs;
    mapping(bytes32 => mapping(address => bool)) public hasEvaluatorVoted;
    mapping(uint8 => PendingRotation) public pendingRotations;
    mapping(address => bool) public approvedFundingRouters;

    event FundingRouterUpdated(address indexed router, bool approved);

    event JobFunded(
        bytes32 indexed jobId,
        address indexed buyer,
        address indexed provider,
        uint256 usdcAmount,
        uint256 feeAmount,
        uint8 requiredApprovals,
        uint64 expiresAt
    );
    event DeliverableSubmitted(bytes32 indexed jobId, address indexed provider, bytes32 deliverableHash);
    event DisputeRaised(bytes32 indexed jobId, address indexed buyer, uint8 escalatedRequiredApprovals);
    event VerdictVoteCast(bytes32 indexed jobId, address indexed evaluator, bool approved, uint8 approveVotes, uint8 rejectVotes);
    event JobSettled(bytes32 indexed jobId, address indexed provider, uint256 providerPayout, uint256 treasuryFee, bytes32 auditAttestation);
    event JobRefunded(bytes32 indexed jobId, address indexed buyer, uint256 refundedAmount, JobState finalState);
    event EvaluatorRotationProposed(uint8 indexed slot, address indexed currentEvaluator, address indexed proposedEvaluator, uint64 executeAfter);
    event EvaluatorRotationExecuted(uint8 indexed slot, address indexed oldEvaluator, address indexed newEvaluator);
    event EvaluatorRotationCancelled(uint8 indexed slot, address indexed cancelledProposal);

    error Unauthorized();
    error InvalidParameters();
    error DuplicateEvaluator();
    error InvalidSlot();
    error InvalidState();
    error AlreadyVoted();
    error BelowMinTicket();
    error AboveMaxCap();
    error NotExpiredYet();
    error JobExpired();
    error DeliverableNotSubmitted();
    error UnauthorizedBuyerDelegation();
    error TimelockNotElapsed();
    error NoPendingRotation();
    error TransferFailed();
    error ReentrancyBlocked();

    modifier nonReentrant() {
        if (_unlocked != 1) revert ReentrancyBlocked();
        _unlocked = 2;
        _;
        _unlocked = 1;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier onlyEvaluator() {
        if (!isEvaluator(msg.sender)) revert Unauthorized();
        _;
    }

    constructor(address _usdc, address[3] memory _evaluators, address _treasury) {
        if (_usdc == address(0) || _treasury == address(0)) revert InvalidParameters();
        if (_evaluators[0] == address(0) || _evaluators[1] == address(0) || _evaluators[2] == address(0)) {
            revert InvalidParameters();
        }
        if (
            _evaluators[0] == _evaluators[1] ||
            _evaluators[0] == _evaluators[2] ||
            _evaluators[1] == _evaluators[2]
        ) {
            revert DuplicateEvaluator();
        }
        owner = msg.sender;
        usdc = IERC20MinimalV2(_usdc);
        evaluators = _evaluators;
        treasury = _treasury;
    }

    function isEvaluator(address account) public view returns (bool) {
        return account == evaluators[0] || account == evaluators[1] || account == evaluators[2];
    }

    function setApprovedFundingRouter(address router, bool approved) external onlyOwner {
        if (router == address(0)) revert InvalidParameters();
        approvedFundingRouters[router] = approved;
        emit FundingRouterUpdated(router, approved);
    }

    function openAndFundJob(
        bytes32 jobId,
        address buyer,
        address provider,
        uint256 usdcAmount,
        uint64 timeoutSeconds
    ) external nonReentrant {
        if (jobs[jobId].state != JobState.None) revert InvalidState();
        if (buyer == address(0) || provider == address(0) || timeoutSeconds < 60) revert InvalidParameters();
        if (buyer != msg.sender && !approvedFundingRouters[msg.sender]) revert UnauthorizedBuyerDelegation();
        if (usdcAmount < minOrderUsdc) revert BelowMinTicket();
        if (usdcAmount > maxOrderCapUsdc) revert AboveMaxCap();

        uint256 activeBps = usdcAmount >= volumeDiscountThresholdUsdc ? discountedFeeBps : standardFeeBps;
        uint256 calculatedFee = (usdcAmount * activeBps) / 10_000;
        if (calculatedFee < minFeeUsdc) calculatedFee = minFeeUsdc;

        uint8 reqApprovals = usdcAmount >= highTicketQuorumThresholdUsdc ? QUORUM_THRESHOLD : 1;
        uint64 expiry = uint64(block.timestamp) + timeoutSeconds;

        jobs[jobId] = Job({
            buyer: buyer,
            provider: provider,
            usdcAmount: usdcAmount,
            feeAmount: calculatedFee,
            expiresAt: expiry,
            deliverableHash: bytes32(0),
            auditAttestation: bytes32(0),
            requiredApprovals: reqApprovals,
            approveVotes: 0,
            rejectVotes: 0,
            state: JobState.Funded
        });

        if (!usdc.transferFrom(msg.sender, address(this), usdcAmount)) revert TransferFailed();

        emit JobFunded(jobId, buyer, provider, usdcAmount, calculatedFee, reqApprovals, expiry);
    }

    function submitDeliverableHash(bytes32 jobId, bytes32 deliverableHash) external {
        Job storage job = jobs[jobId];
        if (job.state != JobState.Funded) revert InvalidState();
        if (msg.sender != job.provider) revert Unauthorized();
        if (deliverableHash == bytes32(0)) revert InvalidParameters();

        job.deliverableHash = deliverableHash;
        job.state = JobState.Submitted;

        emit DeliverableSubmitted(jobId, msg.sender, deliverableHash);
    }

    /**
     * @notice Buyer appeal mechanism: escalates any open job to require 2-of-3 evaluator quorum.
     */
    function raiseDispute(bytes32 jobId) external {
        Job storage job = jobs[jobId];
        if (job.state != JobState.Funded && job.state != JobState.Submitted) revert InvalidState();
        if (msg.sender != job.buyer) revert Unauthorized();

        job.state = JobState.Disputed;
        job.requiredApprovals = QUORUM_THRESHOLD;

        emit DisputeRaised(jobId, msg.sender, QUORUM_THRESHOLD);
    }

    /**
     * @notice Casts an evaluator verdict.
     * @dev Strictly enforces EIP-8183 approval invariants:
     *      - Approval (`approved == true`) REQUIRES `block.timestamp <= job.expiresAt` (zero race against
     *        `claimTimeoutRefund`) AND `job.deliverableHash != bytes32(0)` in `Submitted` or `Disputed` state.
     *      - Rejection (`approved == false`) is permitted from `Funded`, `Submitted`, or `Disputed` to allow
     *        early buyer refund when a provider fails to deliver.
     */
    function submitVerdict(
        bytes32 jobId,
        bool approved,
        bytes32 auditAttestation
    ) external onlyEvaluator nonReentrant {
        Job storage job = jobs[jobId];
        if (
            job.state != JobState.Funded &&
            job.state != JobState.Submitted &&
            job.state != JobState.Disputed
        ) revert InvalidState();
        if (approved) {
            if (block.timestamp > job.expiresAt) revert JobExpired();
            if (job.deliverableHash == bytes32(0) || job.state == JobState.Funded) {
                revert DeliverableNotSubmitted();
            }
        }
        if (hasEvaluatorVoted[jobId][msg.sender]) revert AlreadyVoted();

        hasEvaluatorVoted[jobId][msg.sender] = true;
        if (approved) {
            job.approveVotes += 1;
        } else {
            job.rejectVotes += 1;
        }

        emit VerdictVoteCast(jobId, msg.sender, approved, job.approveVotes, job.rejectVotes);

        uint256 total = job.usdcAmount;
        if (job.approveVotes >= job.requiredApprovals) {
            uint256 fee = job.feeAmount;
            uint256 payout = total - fee;
            job.auditAttestation = auditAttestation;
            job.state = JobState.SettledApproved;

            if (!usdc.transfer(job.provider, payout)) revert TransferFailed();
            if (!usdc.transfer(treasury, fee)) revert TransferFailed();

            emit JobSettled(jobId, job.provider, payout, fee, auditAttestation);
        } else if (job.rejectVotes >= job.requiredApprovals) {
            job.auditAttestation = auditAttestation;
            job.state = JobState.RefundedRejected;

            if (!usdc.transfer(job.buyer, total)) revert TransferFailed();

            emit JobRefunded(jobId, job.buyer, total, JobState.RefundedRejected);
        }
    }

    /**
     * @notice Deadman Switch: if the provider or evaluators stall past `expiresAt`, anyone can trigger a 100% buyer refund.
     */
    function claimTimeoutRefund(bytes32 jobId) external nonReentrant {
        Job storage job = jobs[jobId];
        if (
            job.state != JobState.Funded &&
            job.state != JobState.Submitted &&
            job.state != JobState.Disputed
        ) revert InvalidState();
        if (block.timestamp <= job.expiresAt) revert NotExpiredYet();

        uint256 total = job.usdcAmount;
        job.state = JobState.RefundedExpired;

        if (!usdc.transfer(job.buyer, total)) revert TransferFailed();

        emit JobRefunded(jobId, job.buyer, total, JobState.RefundedExpired);
    }

    /**
     * @notice Step 1 of 48h timelocked evaluator rotation.
     */
    function proposeEvaluatorRotation(uint8 slot, address newEvaluator) external onlyOwner {
        if (slot >= 3) revert InvalidSlot();
        if (newEvaluator == address(0)) revert InvalidParameters();
        if (isEvaluator(newEvaluator)) revert DuplicateEvaluator();

        uint64 executeAfter = uint64(block.timestamp) + ROTATION_TIMELOCK_SECONDS;
        pendingRotations[slot] = PendingRotation({
            proposedEvaluator: newEvaluator,
            executeAfter: executeAfter,
            active: true
        });

        emit EvaluatorRotationProposed(slot, evaluators[slot], newEvaluator, executeAfter);
    }

    /**
     * @notice Step 2: executes evaluator rotation strictly after 48h timelock elapses.
     */
    function executeEvaluatorRotation(uint8 slot) external onlyOwner {
        if (slot >= 3) revert InvalidSlot();
        PendingRotation memory p = pendingRotations[slot];
        if (!p.active) revert NoPendingRotation();
        if (block.timestamp < p.executeAfter) revert TimelockNotElapsed();
        if (isEvaluator(p.proposedEvaluator)) revert DuplicateEvaluator();

        address old = evaluators[slot];
        evaluators[slot] = p.proposedEvaluator;
        delete pendingRotations[slot];

        emit EvaluatorRotationExecuted(slot, old, p.proposedEvaluator);
    }

    function cancelEvaluatorRotation(uint8 slot) external onlyOwner {
        if (slot >= 3) revert InvalidSlot();
        PendingRotation memory p = pendingRotations[slot];
        if (!p.active) revert NoPendingRotation();

        delete pendingRotations[slot];
        emit EvaluatorRotationCancelled(slot, p.proposedEvaluator);
    }
}
