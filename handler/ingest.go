package handler

import (
	"fmt"
	"log"

	"agentdna-ratelimit-auth/db"
)

// IngestIntentTxn stores one intent_workflow txn the way /rubix/v1/tx does,
// without sending it to the Rubix node. It is for txns already on chain, such
// as ones read back from the node's NFT chain data into a dev database.
//
// It runs the proxy's checks in the same order (parse, validate, every actor
// registered) and then handleIntentWorkflow, so the txn becomes the intent's
// next branch. The txn is stored as successful.
//
// Each call adds a branch. Calling it twice with the same txn stores it twice.
func (h *Handler) IngestIntentTxn(nft NFTInfo) (intentID string, ids []string, err error) {
	data, err := parseIntentWorkflow(nft.Data)
	if err == nil {
		err = validateIntentWorkflow(data)
	}
	if err != nil {
		return "", nil, fmt.Errorf("invalid intent_workflow txn: %w", err)
	}
	unknown, err := h.db.UnregisteredDIDs(intentActorDIDs(data, nft.Initiator))
	if err != nil {
		return data.Id, nil, fmt.Errorf("actor lookup: %w", err)
	}
	if len(unknown) > 0 {
		return data.Id, nil, fmt.Errorf("actors not registered as a user, agent or admin service: %v", unknown)
	}
	branch, err := h.handleIntentWorkflow(nft, data, db.ChainSuccessful, nil)
	if err != nil {
		return data.Id, nil, err
	}
	log.Printf("[ingest] intent_id=%s stored %d interaction(s)", data.Id, len(branch.InsertedIDs))
	return data.Id, branch.InsertedIDs, nil
}
