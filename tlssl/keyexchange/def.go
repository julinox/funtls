package keyexchange

type KeyExchange interface {
	Public() []byte
	Params() []byte
	SharedSecret([]byte) ([]byte, error)
}
