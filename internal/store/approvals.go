package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Approval statuses. A request starts pending; a human moves it to running
// (approved, the action is executing) or denied; it ends done or failed.
// Nobody answering in time makes it expired.
const (
	ApprovalPending = "pending"
	ApprovalRunning = "running"
	ApprovalDone    = "done"
	ApprovalFailed  = "failed"
	ApprovalDenied  = "denied"
	ApprovalExpired = "expired"
)

// approvalsKeep bounds the history; older decided requests are pruned.
const approvalsKeep = 500

// Approval is a change an API token (an AI agent) asked for and a human has
// to answer. Params and Plan are JSON written by the server, never by the
// agent verbatim.
type Approval struct {
	ID        int64           `json:"id"`
	CreatedAt time.Time       `json:"created_at"`
	ExpiresAt time.Time       `json:"expires_at"`
	TokenID   int64           `json:"-"`
	TokenName string          `json:"token"`
	Requester string          `json:"requester"` // panel user the token belongs to
	Kind      string          `json:"kind"`
	Summary   string          `json:"summary"`
	Reason    string          `json:"reason"`
	Params    json.RawMessage `json:"params"`
	Plan      json.RawMessage `json:"plan,omitempty"`
	Status    string          `json:"status"`
	DecidedBy string          `json:"decided_by,omitempty"`
	DecidedAt time.Time       `json:"decided_at,omitzero"`
	Result    string          `json:"result,omitempty"`
}

const approvalCols = `id, created_at, expires_at, token_id, token_name, requester, kind, summary,
	reason, params, plan, status, decided_by, decided_at, result`

func (s *Store) CreateApproval(a *Approval) (*Approval, error) {
	plan := string(a.Plan)
	res, err := s.DB.Exec(
		`INSERT INTO approvals(created_at, expires_at, token_id, token_name, requester, kind, summary, reason, params, plan, status)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.CreatedAt.Unix(), a.ExpiresAt.Unix(), a.TokenID, a.TokenName, a.Requester, a.Kind, a.Summary,
		a.Reason, string(a.Params), plan, ApprovalPending,
	)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	_, _ = s.DB.Exec(`DELETE FROM approvals WHERE status NOT IN (?, ?) AND id <= ?`,
		ApprovalPending, ApprovalRunning, id-approvalsKeep)
	return s.GetApproval(id)
}

// GetApproval returns nil, nil when there is no such request.
func (s *Store) GetApproval(id int64) (*Approval, error) {
	s.expireApprovals()
	a, err := scanApproval(s.DB.QueryRow(`SELECT `+approvalCols+` FROM approvals WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

// ListApprovals returns the newest requests first.
func (s *Store) ListApprovals(limit int) ([]*Approval, error) {
	s.expireApprovals()
	rows, err := s.DB.Query(`SELECT `+approvalCols+` FROM approvals ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Approval{}
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CountPendingApprovals counts unanswered requests; tokenID > 0 limits the
// count to that token.
func (s *Store) CountPendingApprovals(tokenID int64) (int, error) {
	s.expireApprovals()
	var n int
	q, args := `SELECT COUNT(*) FROM approvals WHERE status = ?`, []any{ApprovalPending}
	if tokenID > 0 {
		q += ` AND token_id = ?`
		args = append(args, tokenID)
	}
	err := s.DB.QueryRow(q, args...).Scan(&n)
	return n, err
}

// DecideApproval moves a pending, unexpired request to status (running or
// denied) on behalf of by. ok=false means someone else already answered it or
// it expired: the caller must not act.
func (s *Store) DecideApproval(id int64, status, by, result string) (ok bool, err error) {
	now := nowUnix()
	res, err := s.DB.Exec(
		`UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?, result = ?
		 WHERE id = ? AND status = ? AND expires_at > ?`,
		status, by, now, result, id, ApprovalPending, now)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// FinishApproval records how an approved action ended.
func (s *Store) FinishApproval(id int64, status, result string) error {
	_, err := s.DB.Exec(`UPDATE approvals SET status = ?, result = ? WHERE id = ? AND status = ?`,
		status, result, id, ApprovalRunning)
	return err
}

// FailRunningApprovals closes requests left running by a previous process.
func (s *Store) FailRunningApprovals(result string) error {
	_, err := s.DB.Exec(`UPDATE approvals SET status = ?, result = ? WHERE status = ?`,
		ApprovalFailed, result, ApprovalRunning)
	return err
}

func (s *Store) expireApprovals() {
	_, _ = s.DB.Exec(`UPDATE approvals SET status = ? WHERE status = ? AND expires_at <= ?`,
		ApprovalExpired, ApprovalPending, nowUnix())
}

type approvalScanner interface{ Scan(dest ...any) error }

func scanApproval(row approvalScanner) (*Approval, error) {
	var (
		a                         Approval
		created, expires, decided int64
		params, plan              string
	)
	if err := row.Scan(&a.ID, &created, &expires, &a.TokenID, &a.TokenName, &a.Requester, &a.Kind, &a.Summary,
		&a.Reason, &params, &plan, &a.Status, &a.DecidedBy, &decided, &a.Result); err != nil {
		return nil, err
	}
	a.CreatedAt, a.ExpiresAt = time.Unix(created, 0).UTC(), time.Unix(expires, 0).UTC()
	if decided > 0 {
		a.DecidedAt = time.Unix(decided, 0).UTC()
	}
	a.Params = json.RawMessage(params)
	if plan != "" {
		a.Plan = json.RawMessage(plan)
	}
	return &a, nil
}
