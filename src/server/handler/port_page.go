package handler

import (
	"net/http"
	"strconv"

	"github.com/apimgr/ipgaze/src/common/httputil"
	i18n "github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/server/model"
)

type portCheckFunc func(*http.Request, string) (model.PortResponse, error)

type portPageData struct {
	PageData
	Port      uint64
	IP        string
	Checked   bool
	Reachable bool
	Error     string
	Invalid   bool
}

func (h *PagesHandler) PortCheckPageHandler(w http.ResponseWriter, r *http.Request, rawPort string, check portCheckFunc) {
	data := portPageData{PageData: h.NewPageData(r)}
	if rawPort == "" {
		rawPort = normalizeTextInput(r.URL.Query().Get("port"))
	}
	rawPort = normalizeTextInput(rawPort)
	if rawPort == "" {
		if rejectJSONWithoutAPIPair(w, r) {
			return
		}
		h.renderNegotiated(w, r, "port.tmpl", data, nil)
		return
	}
	port, parseErr := strconv.ParseUint(rawPort, 10, 16)
	if parseErr != nil || port < 1 || port > 65535 {
		data.Error = i18n.T(r.Context(), "port_page.invalid_port")
		data.Invalid = true
		if httputil.AcceptsMediaType(r.Header, jsonMediaType) || httputil.IsOurCliClient(r.UserAgent()) {
			SendAPIResponseErrorForRequest(w, r, http.StatusBadRequest, "BAD_REQUEST", "errors.bad_request", nil)
			return
		}
		buf := newBufferedResponseWriter()
		h.renderNegotiated(buf, r, "port.tmpl", data, nil)
		for name, values := range buf.headers {
			w.Header().Del(name)
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		status := buf.status
		if status == 0 || status == http.StatusOK {
			status = http.StatusBadRequest
		}
		w.WriteHeader(status)
		_, _ = w.Write(buf.body.Bytes())
		return
	}
	data.Port = port
	if check == nil {
		data.Error = i18n.T(r.Context(), "errors.maintenance_mode")
		if httputil.AcceptsMediaType(r.Header, jsonMediaType) || httputil.IsOurCliClient(r.UserAgent()) {
			SendAPIResponseErrorForRequest(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "errors.maintenance_mode", nil)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		h.renderNegotiated(w, r, "port.tmpl", data, nil)
		return
	}
	response, err := check(r, rawPort)
	if err != nil {
		data.Error = i18n.T(r.Context(), "errors.server_error")
		if httputil.AcceptsMediaType(r.Header, jsonMediaType) || httputil.IsOurCliClient(r.UserAgent()) {
			SendAPIResponseErrorForRequest(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "errors.server_error", nil)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		h.renderNegotiated(w, r, "port.tmpl", data, nil)
		return
	}
	data.Checked = true
	data.IP = response.IP.String()
	data.Reachable = response.Reachable
	h.renderNegotiated(w, r, "port.tmpl", data, response)
}
