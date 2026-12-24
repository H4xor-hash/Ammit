// Package api holds the description of the REST interface.
package api

import _ "embed"

// Spec is the OpenAPI document, also served at /api/v1/openapi.yaml.
//
//go:embed openapi.yaml
var Spec []byte
