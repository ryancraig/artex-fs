// Closed CUE contract for typed engagement credentials.
package contracts

#CredentialStatus: "active" | "expired" | "revoked" | "unverified"
#PrincipalKind:    "user" | "machine" | "agent" | "service"

_credentialBase: {
	status?:         #CredentialStatus | *"active"
	description?:    string
	principal_kind?: #PrincipalKind
	subject?:        string
	delegator?:      string
	target?:         string
}

#PasswordCredential: {
	_credentialBase
	type:     "password"
	username: string & !=""
	password: string & !=""
}

#BearerJWTCredential: {
	_credentialBase
	type:  "bearer_jwt"
	token: string & !=""
}

#OAuth2ClientCredential: {
	_credentialBase
	type:          "oauth2_client"
	client_id:     string & !=""
	client_secret: string & !=""
	token_url:     string & !=""
	scopes?:       [...string & !=""]
}

#SSHKeyCredential: {
	_credentialBase
	type:        "ssh_key"
	username:    string & !=""
	private_key: string & !=""
	public_key?: string
}

#SSHCertCredential: {
	_credentialBase
	type:        "ssh_cert"
	username:    string & !=""
	private_key: string & !=""
	certificate: string & !=""
	key_id?:     string
}

#MTLSClientCredential: {
	_credentialBase
	type:        "mtls_client"
	client_cert: string & !=""
	client_key:  string & !=""
	ca_cert?:    string
}

#Credential: #PasswordCredential | #BearerJWTCredential | #OAuth2ClientCredential | #SSHKeyCredential | #SSHCertCredential | #MTLSClientCredential
