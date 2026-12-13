package api

import "github.com/alessiobravi/rpm_improved/core/internal/model"

// TrafficView carries the shaping plus the thing people actually want to
// know: what this host can consume at peak.
//
// Computed server-side rather than in the interface, because the answer
// depends on how nginx composes limit_rate with limit_conn, and that is
// not something a front end should have to know -- nor something two
// front ends should work out differently.
type TrafficView struct {
	Enabled           bool `json:"enabled"`
	MaxConnections    int  `json:"max_connections"`
	ConnectionsPerIP  int  `json:"connections_per_ip"`
	RateKBps          int  `json:"rate_kbps"`
	BurstKB           int  `json:"burst_kb"`
	RequestsPerSecond int  `json:"requests_per_second"`
	RequestBurst      int  `json:"request_burst"`
	RequestNoDelay    bool `json:"request_nodelay"`

	// PeakKBpsPerNode is zero when the settings do not add up to a cap --
	// a rate with no connection limit is not one, and neither is a
	// connection limit with no rate.
	PeakKBpsPerNode int `json:"peak_kbps_per_node"`
}

func trafficView(t *model.HostTraffic) *TrafficView {
	if t == nil {
		return nil
	}
	return &TrafficView{
		Enabled:        true,
		MaxConnections: t.MaxConnections, ConnectionsPerIP: t.ConnectionsPerIP,
		RateKBps: t.RateKBps, BurstKB: t.BurstKB,
		RequestsPerSecond: t.RequestsPerSecond, RequestBurst: t.RequestBurst,
		RequestNoDelay:  t.RequestNoDelay,
		PeakKBpsPerNode: t.PeakKBps(),
	}
}
