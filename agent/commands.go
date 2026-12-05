// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"withmestra.com/agent/client"
	"withmestra.com/agent/device"
	"withmestra.com/agent/panelctl"
	"withmestra.com/agent/protocol"
	"withmestra.com/panels"
)

// commandTimeout bounds one command, so a device operation that hangs cannot stop the heartbeats for good.
const commandTimeout = 2 * time.Minute

// Result error codes, besides the protocol's "unsupported".
const (
	codeBadArgs  = "bad_args"
	codeNoPanel  = "no_panel"
	codeFailed   = "failed"
	codeInvalid  = "invalid"
	detailMax    = 512
	unknownError = "unsupported"
)

func failure(code string, err error) protocol.CommandResult {
	return protocol.CommandResult{Error: code, Detail: truncate(err.Error(), detailMax)}
}

// failureOf turns an error from a device operation into a result: an operation the device cannot do is
// "unsupported", anything else "failed".
func failureOf(err error) protocol.CommandResult {
	if errors.Is(err, device.ErrUnsupported) || errors.Is(err, panels.ErrUnsupported) {
		return failure("unsupported", err)
	}
	return failure(codeFailed, err)
}

// handleCommands runs the commands of one heartbeat reply, in order, and posts each result. A command is never
// acted on twice in a run: when the server delivers an id again (it did not get the result), the stored result
// is posted again instead.
func (a *Agent) handleCommands(ctx context.Context, reply protocol.HeartbeatReply) {
	if err := reply.Validate(); err != nil {
		a.log.Warn("the server's reply breaks the protocol; handling what is valid", "error", err)
	}
	cmds := reply.Commands
	if len(cmds) > protocol.MaxCommands {
		a.log.Warn("too many commands in one reply; ignoring the rest", "count", len(cmds))
		cmds = cmds[:protocol.MaxCommands]
	}
	for _, c := range cmds {
		if a.fatal != nil {
			return
		}
		if err := c.Validate(); err != nil {
			a.log.Warn("dropping an invalid command", "error", err)
			if protocol.ValidID(c.ID) {
				a.post(ctx, c.ID, failure(codeInvalid, err))
			}
			continue
		}
		if prev, ok := a.seen[c.ID]; ok {
			a.post(ctx, c.ID, prev)
			continue
		}
		res, after := a.exec(ctx, c)
		a.remember(c.ID, res)
		a.log.Info("command", "id", c.ID, "action", c.Action, "ok", res.OK, "error", res.Error)
		a.post(ctx, c.ID, res)
		if after != nil {
			after()
		}
	}
}

func (a *Agent) remember(id string, res protocol.CommandResult) {
	a.seen[id] = res
	a.seenOrder = append(a.seenOrder, id)
	if len(a.seenOrder) > seenMax {
		delete(a.seen, a.seenOrder[0])
		a.seenOrder = a.seenOrder[1:]
	}
}

// post sends a command's result. A server that no longer holds the command answers not found, which is fine.
func (a *Agent) post(ctx context.Context, id string, res protocol.CommandResult) {
	err := a.o.Client.Result(ctx, id, res)
	switch {
	case err == nil, errors.Is(err, client.ErrNotFound):
	case errors.Is(err, client.ErrUnknownDevice):
		a.markUnknown()
	default:
		a.log.Warn("could not post a command result", "id", id, "error", err)
	}
}

// exec runs one command. after, when set, runs once the result is posted: a reboot is started only then, since
// nothing is posted after it.
func (a *Agent) exec(ctx context.Context, c protocol.Command) (res protocol.CommandResult, after func()) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	ok := protocol.CommandResult{OK: true}
	switch c.Action {
	case protocol.ActionReboot:
		return protocol.CommandResult{OK: true, Detail: "rebooting"}, func() {
			if err := a.o.Ops.Reboot(context.WithoutCancel(ctx)); err != nil {
				a.setErr("reboot", fmt.Errorf("reboot: %w", err))
			}
		}

	case protocol.ActionRestartApp:
		if err := a.o.Kiosk.Restart(ctx); err != nil {
			return failure(codeFailed, err), nil
		}
		a.NoteRestart()
		return ok, nil

	case protocol.ActionRefetch:
		if err := a.syncConfig(ctx); err != nil {
			if a.fatal != nil {
				return failure(codeFailed, errors.New("this device was removed")), nil
			}
			return failure(codeFailed, err), nil
		}
		return ok, nil

	case protocol.ActionScreenshot:
		png, err := a.o.Ops.Screenshot(ctx)
		if err != nil {
			return failureOf(err), nil
		}
		if err := a.o.Client.UploadScreenshot(ctx, c.ID, png); err != nil {
			return failure(codeFailed, err), nil
		}
		return ok, nil

	case protocol.ActionLogs:
		if a.logf == nil {
			return failure(codeFailed, errors.New("the agent has no log file")), nil
		}
		tail, err := a.logf.Tail(LogUploadMax)
		if err != nil {
			return failure(codeFailed, err), nil
		}
		gz, err := gzipBytes(tail)
		if err != nil {
			return failure(codeFailed, err), nil
		}
		if err := a.o.Client.UploadLogs(ctx, c.ID, gz); err != nil {
			return failure(codeFailed, err), nil
		}
		return ok, nil

	case protocol.ActionVolume:
		var args struct {
			Level *int `json:"level"`
		}
		if err := json.Unmarshal(c.Args, &args); err != nil || args.Level == nil || *args.Level < 0 || *args.Level > 100 {
			return failure(codeBadArgs, errors.New("volume needs a level from 0 to 100")), nil
		}
		if err := a.o.Ops.SetVolume(ctx, *args.Level); err != nil {
			return failureOf(err), nil
		}
		return ok, nil

	case protocol.ActionDisplayPower:
		var args struct {
			On *bool `json:"on"`
		}
		if err := json.Unmarshal(c.Args, &args); err != nil || args.On == nil {
			return failure(codeBadArgs, errors.New("display_power needs on: true or false")), nil
		}
		if err := a.o.Ops.SetDisplayPower(ctx, *args.On); err != nil {
			return failureOf(err), nil
		}
		return ok, nil

	case protocol.ActionPanel:
		var args protocol.PanelArgs
		if err := json.Unmarshal(c.Args, &args); err != nil || args.Command == "" {
			return failure(codeBadArgs, errors.New("panel needs a command")), nil
		}
		if a.o.Panel == nil || !a.o.Panel.Configured() {
			return failure(codeNoPanel, panelctl.ErrNoPanel), nil
		}
		value := ""
		if args.Value != nil {
			value = strconv.Itoa(*args.Value)
		}
		switch err := a.o.Panel.Do(ctx, args.Command, value); {
		case err == nil:
			return ok, nil
		case errors.Is(err, panelctl.ErrBadValue):
			return failure(codeBadArgs, err), nil
		default:
			return failureOf(err), nil
		}
	}
	return protocol.CommandResult{Error: unknownError, Detail: "unknown action " + strconv.Quote(c.Action)}, nil
}
