package db

// StoreAdminService registers an admin service (the AgentDNA gateway) by its
// DID, or renames the one already registered under it. created reports which.
//
// A registered service's DID is accepted as an actor in transactions (see
// UnregisteredDIDs) and shown by its name.
func (d *DB) StoreAdminService(did, name, orgID string) (created bool, err error) {
	// xmax is 0 only on a row this statement inserted.
	err = d.conn.QueryRow(`
		INSERT INTO admin_services (did, name, organization_id)
		VALUES ($1, $2, $3)
		ON CONFLICT (did) DO UPDATE SET
			name            = EXCLUDED.name,
			organization_id = EXCLUDED.organization_id
		RETURNING xmax = 0`, did, name, orgID).Scan(&created)
	return created, err
}

// GetAdminServiceName returns the name of the service registered under did.
func (d *DB) GetAdminServiceName(did string) (string, error) {
	var name string
	err := d.conn.QueryRow(`SELECT name FROM admin_services WHERE did = $1`, did).Scan(&name)
	return name, err
}
