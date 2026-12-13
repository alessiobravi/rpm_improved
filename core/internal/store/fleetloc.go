package store

import (
	"context"
	"fmt"
)

// FleetLocation returns the point and the name somebody chose for it.
// The name is stored because a box that said "Milan" and came back
// showing two numbers has forgotten the answer it was given.
func (s *Store) FleetLocation(ctx context.Context, tenant int64) (float64, float64, string, bool) {
	var lat, lon *float64
	var place string
	if err := s.Pool.QueryRow(ctx,
		`SELECT fleet_lat, fleet_lon, coalesce(fleet_place,'') FROM tenant_setting WHERE tenant_id=$1`,
		tenant).Scan(&lat, &lon, &place); err != nil {
		return 0, 0, "", false
	}
	if lat == nil || lon == nil {
		return 0, 0, place, false
	}
	return *lat, *lon, place, true
}

// FleetLocationSave accepts a point on Earth, or nothing at all to go
// back to guessing.
func (s *Store) FleetLocationSave(ctx context.Context, tenant int64, lat, lon *float64, place string) error {
	if (lat == nil) != (lon == nil) {
		return fmt.Errorf("a location needs both a latitude and a longitude")
	}
	if lat != nil && (*lat < -90 || *lat > 90) {
		return fmt.Errorf("latitude %.4f is not on Earth", *lat)
	}
	if lon != nil && (*lon < -180 || *lon > 180) {
		return fmt.Errorf("longitude %.4f is not on Earth", *lon)
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO tenant_setting (tenant_id, fleet_lat, fleet_lon, fleet_place)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (tenant_id) DO UPDATE SET
		  fleet_lat=$2, fleet_lon=$3, fleet_place=$4`,
		tenant, lat, lon, place)
	return err
}
