package run

import (
	"log"

	"github.com/apimgr/ipgaze/src/scheduler"
)

func needsInitialSecurityDataUpdate(cveStatus, trivyStatus string, trivyEnabled bool) bool {
	return cveStatus == "degraded" || (trivyEnabled && trivyStatus == "degraded")
}

func runInitialSecurityDataUpdate(sched *scheduler.Scheduler, cveStatus, trivyStatus string, trivyEnabled bool) {
	if sched == nil || !needsInitialSecurityDataUpdate(cveStatus, trivyStatus, trivyEnabled) {
		return
	}
	if task, ok := sched.Status()["cve_update"]; !ok || !task.Enabled {
		return
	}
	if err := sched.RunNow("cve_update"); err != nil {
		log.Printf("WARN scheduler: initial security-data update was not started: %v", err)
	}
}
