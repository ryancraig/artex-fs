// Package toolcontract makes agent tools whose input agrees with a CUE contract.
package toolcontract

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
	cueschema "github.com/infrashift/lantern/internal/schema"
)

// Build makes a tool from its specification. The name of the tool gives the CUE
// contract. The contract gives the JSON Schema for the model, and Build checks
// each input with it before the tool runs. It panics for a tool that has no
// contract, because that is an error in the source code.
func Build(spec actool.Spec) actool.CoreTool {
	assert.That(spec.Name != "" && spec.Run != nil, "a tool must have a name and a function")
	schema, err := cueschema.ToolSchema("", spec.Name)
	assert.That(err == nil, "a built-in tool must have a CUE contract: "+spec.Name)
	spec.Schema = schema
	run, name := spec.Run, spec.Name
	spec.Run = func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		args, verr := cueschema.VerifyTool("", name, in)
		if verr != nil {
			return refuse(verr), nil
		}
		return run(ctx, args, tc)
	}
	return actool.Build(spec)
}

// refuse gives the exact contract error to the model, so that it can correct
// the call.
func refuse(err error) actool.Result {
	assert.That(err != nil, "a refusal must have an error")
	result := actool.Errorf("invalid arguments: " + err.Error())
	assert.That(result.IsError, "a refusal must be an error result")
	return result
}
