# Diagrammi e approfondimenti (Riccardo Mascotto)

Documentazione redatta durante il tirocinio in FBK.

* [Class diagram dell'autenticazione](./06-Diagrams/auth-class-diagram.md)
* Login interno: [flowchart](./06-Diagrams/internal-diagrams/internal-authentication-flowchart.md) · [sequence diagram](./06-Diagrams/internal-diagrams/internal-authentication-sequence-diagram.md)
* Registrazione interna: [flowchart](./06-Diagrams/internal-diagrams/internal-registration-flowchart.md) · [sequence diagram](./06-Diagrams/internal-diagrams/internal-registration-sequence-diagram.md)
* OpenID Connect: [flowchart](./06-Diagrams/oidc-diagrams/oidc-auth-flowchart.md) · [sequence diagram](./06-Diagrams/oidc-diagrams/oidc-auth-sequence-diagram.md)
* [Autenticazione a più fattori: proof of concept](./07-Mfa/MFA_POC.md)

# Developers documentation

This doc covers the usage of AAC for developing third party applications which leverage AAC for authentication and authorization of both users and clients.

# [Basic Concepts](./01-basic-concepts/00-index.md)

* identity management / authentication / authorization
* realm
* user and identities
* client applications
* identity providers
* attribute providers
* roles and authorities
* custom services (API)


# [Quick Start](./02-quick-start/00-index.md)

Basic
* realm
* identity provider
* client application
* custom services (API) and scopes

Advanced
* user identities
* attributes sets and providers
* roles and authorities
* session management
* audit
    
Expert
* custom claims
* custom attributes mapping
* webhooks
* realm customization
  

# [Usage Scenarios](./03-usage-scenarios/00-index.md)

* Add login to your app
* Call your API
* Using multiple client apps with the same API
* Authorization


# [Topics](./04-reference/00-index.md)

* Identity providers
* Attribute providers
* Client applications
* Custom services
* Users
* Roles
* Audit

# [Standards](./05-standards/00-index.md)

* OAuth2
* OpenID Connect
* SAML
* JWT
* SPID + CIE
* EIDAS
