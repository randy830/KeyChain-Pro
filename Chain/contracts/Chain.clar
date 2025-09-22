;; KeyChain Pro - Multi-signature Wallet Smart Contract
;; A secure multi-signature wallet implementation on Stacks blockchain

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_INVALID_THRESHOLD (err u101))
(define-constant ERR_INSUFFICIENT_SIGNERS (err u102))
(define-constant ERR_WALLET_NOT_FOUND (err u103))
(define-constant ERR_TRANSACTION_NOT_FOUND (err u104))
(define-constant ERR_ALREADY_SIGNED (err u105))
(define-constant ERR_INSUFFICIENT_SIGNATURES (err u106))
(define-constant ERR_TRANSACTION_EXECUTED (err u107))
(define-constant ERR_INVALID_AMOUNT (err u108))

;; Data Variables
(define-data-var next-wallet-id uint u0)
(define-data-var next-tx-id uint u0)

;; Data Maps
(define-map wallets 
    uint 
    {
        name: (string-ascii 50),
        threshold: uint,
        signers: (list 10 principal),
        balance: uint,
        created-at: uint,
        active: bool
    }
)

(define-map wallet-owners 
    {wallet-id: uint, owner: principal} 
    bool
)

(define-map transactions
    uint
    {
        wallet-id: uint,
        recipient: principal,
        amount: uint,
        memo: (optional (string-ascii 200)),
        signatures-count: uint,
        executed: bool,
        created-by: principal,
        created-at: uint
    }
)

(define-map transaction-signatures
    {tx-id: uint, signer: principal}
    bool
)

;; Private Functions
(define-private (is-wallet-signer (wallet-id uint) (user principal))
    (default-to false (map-get? wallet-owners {wallet-id: wallet-id, owner: user}))
)

(define-private (get-wallet-info (wallet-id uint))
    (map-get? wallets wallet-id)
)

(define-private (has-signed (tx-id uint) (signer principal))
    (default-to false (map-get? transaction-signatures {tx-id: tx-id, signer: signer}))
)

;; Public Functions

;; Create a new multi-signature wallet
(define-public (create-wallet (name (string-ascii 50)) (threshold uint) (signers (list 10 principal)))
    (let 
        (
            (wallet-id (var-get next-wallet-id))
            (signers-count (len signers))
        )
        (begin
            (asserts! (> signers-count u0) ERR_INSUFFICIENT_SIGNERS)
            (asserts! (<= threshold signers-count) ERR_INVALID_THRESHOLD)
            (asserts! (> threshold u0) ERR_INVALID_THRESHOLD)
            
            ;; Create wallet
            (map-set wallets wallet-id {
                name: name,
                threshold: threshold,
                signers: signers,
                balance: u0,
                created-at: block-height,
                active: true
            })
            
            ;; Set wallet owners using fold
            (fold set-wallet-owner signers wallet-id)
            
            ;; Increment wallet ID
            (var-set next-wallet-id (+ wallet-id u1))
            
            (ok wallet-id)
        )
    )
)

;; Helper function to set wallet owner using fold
(define-private (set-wallet-owner (signer principal) (wallet-id uint))
    (begin
        (map-set wallet-owners {wallet-id: wallet-id, owner: signer} true)
        wallet-id
    )
)

;; Deposit STX to a multi-sig wallet
(define-public (deposit (wallet-id uint) (amount uint))
    (let
        (
            (wallet (unwrap! (get-wallet-info wallet-id) ERR_WALLET_NOT_FOUND))
        )
        (asserts! (> amount u0) ERR_INVALID_AMOUNT)
        (asserts! (get active wallet) ERR_WALLET_NOT_FOUND)
        
        ;; Transfer STX from sender to contract
        (try! (stx-transfer? amount tx-sender (as-contract tx-sender)))
        
        ;; Update wallet balance
        (map-set wallets wallet-id (merge wallet {
            balance: (+ (get balance wallet) amount)
        }))
        
        (ok true)
    )
)

;; Propose a new transaction
(define-public (propose-transaction (wallet-id uint) (recipient principal) (amount uint) (memo (optional (string-ascii 200))))
    (let
        (
            (wallet (unwrap! (get-wallet-info wallet-id) ERR_WALLET_NOT_FOUND))
            (tx-id (var-get next-tx-id))
        )
        (asserts! (is-wallet-signer wallet-id tx-sender) ERR_UNAUTHORIZED)
        (asserts! (> amount u0) ERR_INVALID_AMOUNT)
        (asserts! (<= amount (get balance wallet)) ERR_INVALID_AMOUNT)
        (asserts! (get active wallet) ERR_WALLET_NOT_FOUND)
        
        ;; Create transaction
        (map-set transactions tx-id {
            wallet-id: wallet-id,
            recipient: recipient,
            amount: amount,
            memo: memo,
            signatures-count: u0,
            executed: false,
            created-by: tx-sender,
            created-at: block-height
        })
        
        ;; Increment transaction ID
        (var-set next-tx-id (+ tx-id u1))
        
        (ok tx-id)
    )
)

;; Sign a transaction
(define-public (sign-transaction (tx-id uint))
    (let
        (
            (tx-info (unwrap! (map-get? transactions tx-id) ERR_TRANSACTION_NOT_FOUND))
            (wallet-id (get wallet-id tx-info))
            (wallet (unwrap! (get-wallet-info wallet-id) ERR_WALLET_NOT_FOUND))
        )
        (asserts! (is-wallet-signer wallet-id tx-sender) ERR_UNAUTHORIZED)
        (asserts! (not (get executed tx-info)) ERR_TRANSACTION_EXECUTED)
        (asserts! (not (has-signed tx-id tx-sender)) ERR_ALREADY_SIGNED)
        
        ;; Record signature
        (map-set transaction-signatures {tx-id: tx-id, signer: tx-sender} true)
        
        ;; Update signature count
        (map-set transactions tx-id (merge tx-info {
            signatures-count: (+ (get signatures-count tx-info) u1)
        }))
        
        (ok true)
    )
)

;; Execute a transaction (if threshold is met)
(define-public (execute-transaction (tx-id uint))
    (let
        (
            (tx-info (unwrap! (map-get? transactions tx-id) ERR_TRANSACTION_NOT_FOUND))
            (wallet-id (get wallet-id tx-info))
            (wallet (unwrap! (get-wallet-info wallet-id) ERR_WALLET_NOT_FOUND))
        )
        (asserts! (is-wallet-signer wallet-id tx-sender) ERR_UNAUTHORIZED)
        (asserts! (not (get executed tx-info)) ERR_TRANSACTION_EXECUTED)
        (asserts! (>= (get signatures-count tx-info) (get threshold wallet)) ERR_INSUFFICIENT_SIGNATURES)
        
        ;; Execute the transfer
        (try! (as-contract (stx-transfer? (get amount tx-info) tx-sender (get recipient tx-info))))
        
        ;; Update wallet balance
        (map-set wallets wallet-id (merge wallet {
            balance: (- (get balance wallet) (get amount tx-info))
        }))
        
        ;; Mark transaction as executed
        (map-set transactions tx-id (merge tx-info {
            executed: true
        }))
        
        (ok true)
    )
)

;; Read-only functions

;; Get wallet information
(define-read-only (get-wallet (wallet-id uint))
    (map-get? wallets wallet-id)
)

;; Get transaction information
(define-read-only (get-transaction (tx-id uint))
    (map-get? transactions tx-id)
)

;; Check if user is a signer for a wallet
(define-read-only (is-signer (wallet-id uint) (user principal))
    (is-wallet-signer wallet-id user)
)

;; Get signature status for a transaction
(define-read-only (get-signature-status (tx-id uint) (signer principal))
    (has-signed tx-id signer)
)

;; Get next wallet ID
(define-read-only (get-next-wallet-id)
    (var-get next-wallet-id)
)

;; Get next transaction ID
(define-read-only (get-next-transaction-id)
    (var-get next-tx-id)
)