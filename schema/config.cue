// Closed CUE contract for on-disk config.json.
package contracts

#SSLMode: "disable" | "allow" | "prefer" | "require" | "verify-ca" | "verify-full"

#DatabaseConfig: {
	dsn?:      string
	host?:     string
	port?:     int & >=1 & <=65535
	user?:     string
	password?: string
	dbname?:   string
	sslmode?:  #SSLMode
}

#Config: {
	database?:  #DatabaseConfig
	skill_dir?: string
}
