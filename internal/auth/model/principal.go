package model

type Principal struct {
	UserID    string
	Email     string
	Role      Role
	SessionID string
}
