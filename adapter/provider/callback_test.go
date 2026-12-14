package provider

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// Post callbacks (observers publishing group state) must run after regular
// callbacks (groups applying the new members), even when the post callback
// was registered first, as the daemon does before the service starts.
func TestUpdateGroupsPostCallbacksRunAfterRegularCallbacks(t *testing.T) {
	t.Parallel()
	factory := log.NewNOPFactory()
	adapter := NewAdapter(context.Background(), nil, nil, nil, factory, factory.Logger(), "sub", "remote", option.ProviderHealthCheckOptions{})

	var order []string
	postElement := adapter.RegisterPostCallback(func(tag string) error {
		require.Equal(t, "sub", tag)
		order = append(order, "post")
		return nil
	})
	adapter.RegisterCallback(func(string) error {
		order = append(order, "group")
		return nil
	})
	adapter.UpdateGroups()
	require.Equal(t, []string{"group", "post"}, order)

	adapter.UnregisterPostCallback(postElement)
	order = nil
	adapter.UpdateGroups()
	require.Equal(t, []string{"group"}, order)
}
