package ethereum

import (
	"context"
	"crypto/sha512"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A value the declared type cannot hold must be refused, not signed as another value.
func TestSignABIParametersRejectsValuesOutOfType(t *testing.T) {
	w, err := NewWalletFromMnemonic(TestAccountMnemonic, "testnet", "http://127.0.0.1:7545")
	require.NoError(t, err)

	for _, c := range []struct{ typ, value string }{
		{"address", "not-an-address"},
		{"address", ""},
		{"address", "0x" + strings.Repeat("ab", 24)},
		{"uint8", "256"},
		{"uint16", "65536"},
		{"uint32", "4294967296"},
		{"uint64", "18446744073709551616"},
		{"uint64", "-1"},
		{"uint128", "0x1" + strings.Repeat("0", 32)},
		{"uint256", "0x1" + strings.Repeat("0", 64)},
		{"uint256", "-1"},
	} {
		_, _, _, err := w.SignABIParameters(context.Background(), []interface{}{c.typ}, c.value)
		assert.Error(t, err, "%s %q", c.typ, c.value)
	}

	for _, c := range []struct{ typ, value string }{
		{"address", "0xa704aa575172f84d917ccaf5ec775da8227ea6c3"},
		{"address", "A704AA575172F84D917CCAF5EC775DA8227EA6C3"},
		{"uint8", "255"},
		{"uint16", "0xffff"},
		{"uint32", "4294967295"},
		{"uint64", "18446744073709551615"},
		{"uint128", "0x" + strings.Repeat("f", 32)},
		{"uint256", "0x" + strings.Repeat("f", 64)},
		{"uint256", "0"},
	} {
		_, _, _, err := w.SignABIParameters(context.Background(), []interface{}{c.typ}, c.value)
		assert.NoError(t, err, "%s %q", c.typ, c.value)
	}
}

// Malformed definitions must come back as errors; they used to panic.
func TestSignABIParametersRejectsMalformedDefinitions(t *testing.T) {
	w, err := NewWalletFromMnemonic(TestAccountMnemonic, "testnet", "http://127.0.0.1:7545")
	require.NoError(t, err)

	tuple := func(keys ...interface{}) map[string]interface{} {
		props := map[string]interface{}{ABI_TUPLE_KEY_ORDER: keys}
		for _, k := range keys {
			props[k.(string)] = "uint256"
		}
		return map[string]interface{}{"tuple": props}
	}

	for name, c := range map[string]struct {
		types  []interface{}
		values []interface{}
	}{
		"empty slice":         {[]interface{}{map[string]interface{}{"slice": "uint256"}}, []interface{}{[]interface{}{}}},
		"duplicate tuple key": {[]interface{}{tuple("a", "a")}, []interface{}{map[string]interface{}{"a": "1", "b": "1"}}},
		"keys equal by title": {[]interface{}{tuple("a", "A")}, []interface{}{map[string]interface{}{"a": "1", "A": "1"}}},
		"unexported key":      {[]interface{}{tuple("_a")}, []interface{}{map[string]interface{}{"_a": "1"}}},
		"key not identifier":  {[]interface{}{tuple("a-b")}, []interface{}{map[string]interface{}{"a-b": "1"}}},
		"fewer values":        {[]interface{}{"uint256", "uint256"}, []interface{}{"1"}},
		"empty slice type":    {[]interface{}{map[string]interface{}{"slice": map[string]interface{}{}}}, []interface{}{[]interface{}{"1"}}},
		"empty tuple field": {[]interface{}{map[string]interface{}{"tuple": map[string]interface{}{
			ABI_TUPLE_KEY_ORDER: []interface{}{"a"}, "a": map[string]interface{}{}}}}, []interface{}{map[string]interface{}{"a": "1"}}},
	} {
		assert.NotPanics(t, func() {
			_, _, _, err := w.SignABIParameters(context.Background(), c.types, c.values...)
			assert.Error(t, err, name)
		}, name)
	}
}

// fakeNode answers the calls a transfer makes and keeps the raw transactions it is sent.
type fakeNode struct {
	raw []string
}

func (f *fakeNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	_ = json.Unmarshal(body, &req)
	var res interface{}
	switch req.Method {
	case "eth_getTransactionCount":
		res = "0x7"
	case "eth_gasPrice":
		res = "0x3b9aca00"
	case "eth_estimateGas":
		res = "0x5208"
	case "eth_sendRawTransaction":
		var s string
		_ = json.Unmarshal(req.Params[0], &s)
		f.raw = append(f.raw, s)
		res = "0x" + strings.Repeat("00", 32)
	}
	out, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": req.ID, "result": res})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

// Transactions must carry the wallet's chain ID, so one signed for a
// testnet cannot be replayed on another chain.
func TestSentTransactionsAreBoundToTheChain(t *testing.T) {
	node := &fakeNode{}
	srv := httptest.NewServer(node)
	defer srv.Close()

	for network, chainID := range map[string]int64{"testnet": 11155111, "livenet": 1} {
		node.raw = nil
		w, err := NewWalletFromMnemonic(TestAccountMnemonic, network, srv.URL)
		require.NoError(t, err)
		to := "0x1DCe55aab29C5417A15C073057Db30CC287AaF89"

		_, err = w.TransferETH(context.Background(), to, "1", nil, nil)
		require.NoError(t, err)
		_, err = w.SendTransaction(context.Background(), to, nil, nil, nil, nil)
		require.NoError(t, err)
		require.Len(t, node.raw, 2)

		for _, raw := range node.raw {
			b, err := hexutil.Decode(raw)
			require.NoError(t, err)
			var tx types.Transaction
			require.NoError(t, tx.UnmarshalBinary(b))
			assert.True(t, tx.Protected())
			assert.EqualValues(t, chainID, tx.ChainId().Int64())
			from, err := types.Sender(types.LatestSignerForChainID(tx.ChainId()), &tx)
			require.NoError(t, err)
			assert.Equal(t, w.Account(), from.Hex())
			assert.Equal(t, to, tx.To().Hex())
		}
	}
}

// A destination that is not an address must be refused, not replaced by the zero address.
func TestSendRejectsInvalidAddress(t *testing.T) {
	node := &fakeNode{}
	srv := httptest.NewServer(node)
	defer srv.Close()
	w, err := NewWalletFromMnemonic(TestAccountMnemonic, "testnet", srv.URL)
	require.NoError(t, err)

	for _, to := range []string{"", "garbage-address", "0x1234"} {
		_, err = w.TransferETH(context.Background(), to, "1", nil, nil)
		assert.Error(t, err, to)
		_, err = w.SendTransaction(context.Background(), to, nil, nil, nil, nil)
		assert.Error(t, err, to)
		_, err = w.ApproveERC20Token(context.Background(), "0x1DCe55aab29C5417A15C073057Db30CC287AaF89", to, "1", nil, nil)
		assert.Error(t, err, to)
	}
	assert.Empty(t, node.raw)
}

// The digest function must describe exactly what SignABIParameters signs.
func TestEIP191ABIDigestMatchesSignature(t *testing.T) {
	w, err := NewWalletFromMnemonic(TestAccountMnemonic, "testnet", "http://127.0.0.1:7545")
	require.NoError(t, err)

	typs := []interface{}{"address", "uint256", map[string]interface{}{"slice": "uint16"}}
	values := []interface{}{"0xa704aa575172f84d917ccaf5ec775da8227ea6c3", "2", []interface{}{"1", "65535"}}

	digest, err := EIP191ABIDigest(typs, values)
	require.NoError(t, err)
	r, s, v, err := w.SignABIParameters(context.Background(), typs, values...)
	require.NoError(t, err)

	sig := append(hexutil.MustDecode(r), hexutil.MustDecode(s)...)
	sig = append(sig, hexutil.MustDecode(v)[0]-27)
	pub, err := crypto.SigToPub(digest, sig)
	require.NoError(t, err)
	assert.Equal(t, w.Account(), crypto.PubkeyToAddress(*pub).Hex())

	_, err = EIP191ABIDigest([]interface{}{"address"}, []interface{}{"not-an-address"})
	assert.Error(t, err)
}

// The environment must not be able to move a wallet to another address.
func TestAccountIgnoresHDWalletFixEnv(t *testing.T) {
	t.Setenv("GO_ETHEREUM_HDWALLET_FIX_ISSUE_179", "1")
	seed := sha512.Sum512([]byte("seed-243"))
	w, err := NewWallet(seed[:], "testnet", "http://127.0.0.1:7545")
	require.NoError(t, err)
	assert.Equal(t, "0x67ec74979C9da3BA43d517153C9e1E5f8A23913e", w.Account())
}
