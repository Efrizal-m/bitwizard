package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/notify"
)

func (s *Server) handleNotifyStatus(w http.ResponseWriter, r *http.Request, a authed) {
	status, err := s.notify.Status(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// notifyDone answers a change to the notifications with the new status, or says what went
// wrong. Problems with the services are not failures of this server.
func (s *Server) notifyDone(w http.ResponseWriter, r *http.Request, a authed, err error) {
	var p *notify.Problem
	switch {
	case err == nil:
		s.handleNotifyStatus(w, r, a)
	case errors.Is(err, notify.ErrUnknown):
		fail(w, http.StatusNotFound, api.CodeNotFound, "this channel is not connected")
	case errors.As(err, &p):
		status := http.StatusBadGateway
		switch p.Code {
		case api.CodeNotifySettings, api.CodeNotifyCode, api.CodeNotifyExpired:
			status = http.StatusBadRequest
		}
		fail(w, status, p.Code, p.Error())
	default:
		s.internal(w, r, err)
	}
}

func (s *Server) handleConnectNotify(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.ConnectNotifyRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.AuthKey) {
		return
	}
	s.notifyDone(w, r, a, s.notify.Connect(r.Context(), req.Channel, req.Zone, s.event(r, a.user.ID, "", "")))
}

func (s *Server) handleConfirmNotify(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.ConfirmNotifyRequest
	if !decode(w, r, &req) {
		return
	}
	s.notifyDone(w, r, a, s.notify.Confirm(context.WithoutCancel(r.Context()), req.Code))
}

func (s *Server) handleCancelNotify(w http.ResponseWriter, r *http.Request, a authed) {
	s.notify.Cancel()
	s.handleNotifyStatus(w, r, a)
}

func (s *Server) handleTestNotify(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.NotifyKindRequest
	if !decode(w, r, &req) {
		return
	}
	s.unhurried(w)
	s.notifyDone(w, r, a, s.notify.Test(context.WithoutCancel(r.Context()), req.Kind))
}

func (s *Server) handleDisconnectNotify(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.DisconnectNotifyRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.AuthKey) {
		return
	}
	s.unhurried(w)
	s.notifyDone(w, r, a, s.notify.Disconnect(context.WithoutCancel(r.Context()), req.Kind, s.event(r, a.user.ID, "", "")))
}

// unhurried gives a request the time to wait for other services.
func (s *Server) unhurried(w http.ResponseWriter) {
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(slowRequest))
}
