;; rights-chainr

;; Transaction failure codes
(define-constant FAILURE_NO_ASSET_FOUND (err u301))
(define-constant FAILURE_ASSET_ALREADY_PRESENT (err u302))
(define-constant FAILURE_IDENTIFIER_INVALID (err u303))
(define-constant FAILURE_QUANTITY_OUT_OF_BOUNDS (err u304))
(define-constant FAILURE_OWNER_MISMATCH (err u305))
(define-constant FAILURE_REGION_FORMAT_ERROR (err u306))
(define-constant FAILURE_ACTION_NOT_PERMITTED (err u307))
(define-constant FAILURE_ACCESS_DENIED (err u308))
(define-constant FAILURE_CREDENTIAL_MALFORMED (err u309))
(define-constant FAILURE_PRINCIPAL_MALFORMED (err u310))
(define-constant FAILURE_WATCHLIST_ALREADY_EXISTS (err u311))
(define-constant FAILURE_WATCHLIST_NOT_FOUND (err u312))

;; Contract deployer principal
(define-constant SUPREME_ADMIN tx-sender)

;; Global asset counter
(define-data-var total-asset-count uint u0)

;; Access control mapping for asset visibility
(define-map access-control-registry
  { asset-id: uint, viewer-principal: principal }
  { 
    access-granted: bool,
    authorized-by: principal,
    grant-block: uint
  }
)

;; Main asset storage structure
(define-map asset-repository
  { asset-id: uint }
  {
    asset-name: (string-ascii 64),
    owner-principal: principal,
    quantity-value: uint,
    creation-block: uint,
    region-code: (string-ascii 32),
    additional-info: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; User watchlist for tracking assets
(define-map user-watchlist
  { watcher-principal: principal, asset-id: uint }
  {
    added-block: uint,
    last-modified-block: uint
  }
)

;; Check if asset exists in repository
(define-private (does-asset-exist (asset-id uint))
  (is-some (map-get? asset-repository { asset-id: asset-id }))
)

;; Verify owner authorization for asset
(define-private (is-owner-authorized (asset-id uint) (caller principal))
  (match (map-get? asset-repository { asset-id: asset-id })
    asset-record (is-eq (get owner-principal asset-record) caller)
    false
  )
)

;; Check viewer access permissions
(define-private (has-view-access (asset-id uint) (caller principal))
  (match (map-get? access-control-registry { asset-id: asset-id, viewer-principal: caller })
    access-record (get access-granted access-record)
    false
  )
)

;; Verify if asset is in user watchlist
(define-private (is-in-watchlist (asset-id uint) (caller principal))
  (is-some (map-get? user-watchlist { watcher-principal: caller, asset-id: asset-id }))
)

;; Validate individual tag format
(define-private (is-tag-valid (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validate complete tag list structure
(define-private (are-tags-valid (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter is-tag-valid tag-list)) (len tag-list))
  )
)

;; Validate principal address format
(define-private (is-principal-valid (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Create new asset in repository
(define-public (create-asset (name (string-ascii 64)) (quantity uint) (region (string-ascii 32)) 
                                    (info (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-asset-id (+ (var-get total-asset-count) u1))
    )
    (asserts! (> (len name) u0) FAILURE_IDENTIFIER_INVALID)
    (asserts! (< (len name) u65) FAILURE_IDENTIFIER_INVALID)
    (asserts! (> quantity u0) FAILURE_QUANTITY_OUT_OF_BOUNDS)
    (asserts! (< quantity u1000000000) FAILURE_QUANTITY_OUT_OF_BOUNDS)
    (asserts! (> (len region) u0) FAILURE_REGION_FORMAT_ERROR)
    (asserts! (< (len region) u33) FAILURE_REGION_FORMAT_ERROR)
    (asserts! (> (len info) u0) FAILURE_IDENTIFIER_INVALID)
    (asserts! (< (len info) u129) FAILURE_IDENTIFIER_INVALID)
    (asserts! (are-tags-valid tags) FAILURE_IDENTIFIER_INVALID)

    (map-insert asset-repository
      { asset-id: next-asset-id }
      {
        asset-name: name,
        owner-principal: tx-sender,
        quantity-value: quantity,
        creation-block: block-height,
        region-code: region,
        additional-info: info,
        tag-collection: tags
      }
    )

    (map-insert access-control-registry
      { asset-id: next-asset-id, viewer-principal: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        grant-block: block-height
      }
    )
    (var-set total-asset-count next-asset-id)
    (ok next-asset-id)
  )
)

;; Modify existing asset information
(define-public (modify-asset (asset-id uint) (name (string-ascii 64)) (quantity uint) 
                                    (region (string-ascii 32)) (info (string-ascii 128)) 
                                    (tags (list 10 (string-ascii 32))))
  (let
    (
      (asset-record (unwrap! (map-get? asset-repository { asset-id: asset-id }) FAILURE_NO_ASSET_FOUND))
    )
    (asserts! (does-asset-exist asset-id) FAILURE_NO_ASSET_FOUND)
    (asserts! (is-eq (get owner-principal asset-record) tx-sender) FAILURE_OWNER_MISMATCH)
    (asserts! (> (len name) u0) FAILURE_IDENTIFIER_INVALID)
    (asserts! (< (len name) u65) FAILURE_IDENTIFIER_INVALID)
    (asserts! (> quantity u0) FAILURE_QUANTITY_OUT_OF_BOUNDS)
    (asserts! (< quantity u1000000000) FAILURE_QUANTITY_OUT_OF_BOUNDS)
    (asserts! (> (len region) u0) FAILURE_REGION_FORMAT_ERROR)
    (asserts! (< (len region) u33) FAILURE_REGION_FORMAT_ERROR)
    (asserts! (> (len info) u0) FAILURE_IDENTIFIER_INVALID)
    (asserts! (< (len info) u129) FAILURE_IDENTIFIER_INVALID)
    (asserts! (are-tags-valid tags) FAILURE_IDENTIFIER_INVALID)

    (map-set asset-repository
      { asset-id: asset-id }
      (merge asset-record { 
        asset-name: name, 
        quantity-value: quantity, 
        region-code: region, 
        additional-info: info, 
        tag-collection: tags 
      })
    )
    (ok true)
  )
)

;; Transfer asset ownership to new principal
(define-public (transfer-ownership (asset-id uint) (recipient principal))
  (let
    (
      (asset-record (unwrap! (map-get? asset-repository { asset-id: asset-id }) FAILURE_NO_ASSET_FOUND))
    )
    (asserts! (does-asset-exist asset-id) FAILURE_NO_ASSET_FOUND)
    (asserts! (is-owner-authorized asset-id tx-sender) FAILURE_OWNER_MISMATCH)
    (asserts! (not (is-eq recipient tx-sender)) FAILURE_CREDENTIAL_MALFORMED)
    (asserts! (is-principal-valid recipient) FAILURE_PRINCIPAL_MALFORMED)

    (map-set asset-repository
      { asset-id: asset-id }
      (merge asset-record { owner-principal: recipient })
    )

    (map-set access-control-registry
      { asset-id: asset-id, viewer-principal: recipient }
      {
        access-granted: true,
        authorized-by: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Admin override for ownership transfer
(define-public (admin-transfer-override (asset-id uint) (recipient principal) (justification (string-ascii 64)))
  (let
    (
      (asset-record (unwrap! (map-get? asset-repository { asset-id: asset-id }) FAILURE_NO_ASSET_FOUND))
    )
    (asserts! (is-eq tx-sender SUPREME_ADMIN) FAILURE_OWNER_MISMATCH)
    (asserts! (does-asset-exist asset-id) FAILURE_NO_ASSET_FOUND)
    (asserts! (is-principal-valid recipient) FAILURE_PRINCIPAL_MALFORMED)
    (asserts! (> (len justification) u0) FAILURE_IDENTIFIER_INVALID)
    (asserts! (< (len justification) u65) FAILURE_IDENTIFIER_INVALID)
    (asserts! (not (is-eq recipient (get owner-principal asset-record))) FAILURE_CREDENTIAL_MALFORMED)

    (map-set asset-repository
      { asset-id: asset-id }
      (merge asset-record { owner-principal: recipient })
    )

    (map-set access-control-registry
      { asset-id: asset-id, viewer-principal: recipient }
      {
        access-granted: true,
        authorized-by: SUPREME_ADMIN,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Authorize viewer access to asset
(define-public (authorize-viewer (asset-id uint) (viewer principal))
  (let
    (
      (asset-record (unwrap! (map-get? asset-repository { asset-id: asset-id }) FAILURE_NO_ASSET_FOUND))
    )
    (asserts! (does-asset-exist asset-id) FAILURE_NO_ASSET_FOUND)
    (asserts! (is-owner-authorized asset-id tx-sender) FAILURE_OWNER_MISMATCH)
    (asserts! (not (is-eq viewer tx-sender)) FAILURE_CREDENTIAL_MALFORMED)

    (map-set access-control-registry
      { asset-id: asset-id, viewer-principal: viewer }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Remove viewer access from asset
(define-public (remove-viewer-access (asset-id uint) (viewer principal))
  (let
    (
      (asset-record (unwrap! (map-get? asset-repository { asset-id: asset-id }) FAILURE_NO_ASSET_FOUND))
      (access-record (unwrap! (map-get? access-control-registry { asset-id: asset-id, viewer-principal: viewer }) FAILURE_OWNER_MISMATCH))
    )
    (asserts! (does-asset-exist asset-id) FAILURE_NO_ASSET_FOUND)
    (asserts! (is-owner-authorized asset-id tx-sender) FAILURE_OWNER_MISMATCH)
    (asserts! (not (is-eq viewer tx-sender)) FAILURE_CREDENTIAL_MALFORMED)

    (map-delete access-control-registry { asset-id: asset-id, viewer-principal: viewer })
    (if (is-in-watchlist asset-id viewer)
      (map-delete user-watchlist { watcher-principal: viewer, asset-id: asset-id })
      true
    )
    (ok true)
  )
)

;; Add asset to user watchlist
(define-public (watchlist-add (asset-id uint))
  (let
    (
      (asset-record (unwrap! (map-get? asset-repository { asset-id: asset-id }) FAILURE_NO_ASSET_FOUND))
    )
    (asserts! (does-asset-exist asset-id) FAILURE_NO_ASSET_FOUND)
    (asserts! (has-view-access asset-id tx-sender) FAILURE_ACCESS_DENIED)
    (asserts! (not (is-in-watchlist asset-id tx-sender)) FAILURE_WATCHLIST_ALREADY_EXISTS)

    (map-insert user-watchlist
      { watcher-principal: tx-sender, asset-id: asset-id }
      {
        added-block: block-height,
        last-modified-block: block-height
      }
    )
    (ok true)
  )
)

;; Verify asset data integrity
(define-public (verify-asset-consistency (asset-id uint))
  (let
    (
      (asset-record (unwrap! (map-get? asset-repository { asset-id: asset-id }) FAILURE_NO_ASSET_FOUND))
      (owner-access (map-get? access-control-registry { asset-id: asset-id, viewer-principal: (get owner-principal asset-record) }))
    )
    (asserts! (does-asset-exist asset-id) FAILURE_NO_ASSET_FOUND)
    (asserts! (is-owner-authorized asset-id tx-sender) FAILURE_OWNER_MISMATCH)

    (asserts! (is-some owner-access) FAILURE_ACCESS_DENIED)
    (asserts! (and (> (len (get asset-name asset-record)) u0) (< (len (get asset-name asset-record)) u65)) FAILURE_IDENTIFIER_INVALID)
    (asserts! (and (> (get quantity-value asset-record) u0) (< (get quantity-value asset-record) u1000000000)) FAILURE_QUANTITY_OUT_OF_BOUNDS)
    (asserts! (and (> (len (get region-code asset-record)) u0) (< (len (get region-code asset-record)) u33)) FAILURE_REGION_FORMAT_ERROR)
    (asserts! (and (> (len (get additional-info asset-record)) u0) (< (len (get additional-info asset-record)) u129)) FAILURE_IDENTIFIER_INVALID)
    (asserts! (are-tags-valid (get tag-collection asset-record)) FAILURE_IDENTIFIER_INVALID)

    (ok true)
  )
)

;; Execute verification with authentication token
(define-public (perform-verification (asset-id uint) (verification-token uint) (operation-name (string-ascii 32)))
  (let
    (
      (asset-record (unwrap! (map-get? asset-repository { asset-id: asset-id }) FAILURE_NO_ASSET_FOUND))
      (access-record (unwrap! (map-get? access-control-registry { asset-id: asset-id, viewer-principal: tx-sender }) FAILURE_ACCESS_DENIED))
      (computed-hash (+ asset-id block-height (get quantity-value asset-record)))
    )
    (asserts! (does-asset-exist asset-id) FAILURE_NO_ASSET_FOUND)
    (asserts! (has-view-access asset-id tx-sender) FAILURE_ACCESS_DENIED)
    (asserts! (> (len operation-name) u0) FAILURE_IDENTIFIER_INVALID)
    (asserts! (< (len operation-name) u33) FAILURE_IDENTIFIER_INVALID)
    (asserts! (> verification-token u0) FAILURE_CREDENTIAL_MALFORMED)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-token u1000)) FAILURE_CREDENTIAL_MALFORMED)

    (map-set access-control-registry
      { asset-id: asset-id, viewer-principal: tx-sender }
      (merge access-record { grant-block: block-height })
    )

    (ok computed-hash)
  )
)

;; Record activity trail for asset
(define-public (record-activity (asset-id uint) (activity-category (string-ascii 32)) (activity-description (string-ascii 96)))
  (let
    (
      (asset-record (unwrap! (map-get? asset-repository { asset-id: asset-id }) FAILURE_NO_ASSET_FOUND))
    )
    (asserts! (does-asset-exist asset-id) FAILURE_NO_ASSET_FOUND)
    (asserts! (has-view-access asset-id tx-sender) FAILURE_ACCESS_DENIED)
    (asserts! (> (len activity-category) u0) FAILURE_IDENTIFIER_INVALID)
    (asserts! (< (len activity-category) u33) FAILURE_IDENTIFIER_INVALID)
    (asserts! (> (len activity-description) u0) FAILURE_IDENTIFIER_INVALID)
    (asserts! (< (len activity-description) u97) FAILURE_IDENTIFIER_INVALID)

    (map-set access-control-registry
      { asset-id: asset-id, viewer-principal: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        grant-block: block-height
      }
    )

    (ok block-height)
  )
)

