// Package advice turns a finding about a package into words and actions: what
// can happen (from the CWE) and the commands that the owner copies into a root
// shell. Nothing is run here. Folder, package and version names can come from
// an attacker, so commands.go treats every one of them as hostile.
package advice

import (
	"slices"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

const impactMalicious = "impact.malicious"

// impacts is ordered from the most to the least dangerous: the first one that
// fits a finding is shown. Every number is in one entry only.
var impacts = []struct {
	key  string
	cwes []string
}{
	{impactMalicious, []string{"CWE-506", "CWE-507", "CWE-508", "CWE-509", "CWE-510", "CWE-511", "CWE-512", "CWE-912"}},
	{"impact.command", []string{"CWE-77", "CWE-78", "CWE-88", "CWE-94", "CWE-95", "CWE-96", "CWE-98", "CWE-470", "CWE-624", "CWE-913", "CWE-917", "CWE-1336"}},
	{"impact.deserialization", []string{"CWE-502"}},
	{"impact.foreign_code", []string{"CWE-426", "CWE-427", "CWE-428", "CWE-494", "CWE-829"}},
	{"impact.upload", []string{"CWE-434"}},
	{"impact.memory", []string{"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-124", "CWE-125", "CWE-126", "CWE-127", "CWE-131", "CWE-190", "CWE-191", "CWE-193", "CWE-415", "CWE-416", "CWE-680", "CWE-786", "CWE-787", "CWE-788", "CWE-805", "CWE-822", "CWE-823", "CWE-824", "CWE-825", "CWE-843"}},
	{"impact.sql", []string{"CWE-89", "CWE-564", "CWE-943"}},
	{"impact.login", []string{"CWE-287", "CWE-288", "CWE-289", "CWE-290", "CWE-294", "CWE-302", "CWE-303", "CWE-304", "CWE-305", "CWE-306", "CWE-620", "CWE-640", "CWE-1390"}},
	{"impact.hardcoded", []string{"CWE-259", "CWE-321", "CWE-798", "CWE-1392", "CWE-1393"}},
	{"impact.path", []string{"CWE-22", "CWE-23", "CWE-24", "CWE-35", "CWE-36", "CWE-59", "CWE-61", "CWE-73"}},
	{"impact.ssrf", []string{"CWE-441", "CWE-918"}},
	{"impact.xxe", []string{"CWE-611"}},
	{"impact.permission", []string{"CWE-250", "CWE-264", "CWE-266", "CWE-269", "CWE-272", "CWE-276", "CWE-284", "CWE-285", "CWE-425", "CWE-639", "CWE-732", "CWE-862", "CWE-863"}},
	{"impact.prototype", []string{"CWE-915", "CWE-1321"}},
	{"impact.fake_data", []string{"CWE-345", "CWE-347", "CWE-353", "CWE-354"}},
	{"impact.session", []string{"CWE-384", "CWE-488", "CWE-613", "CWE-614", "CWE-1004", "CWE-1275"}},
	{"impact.xss", []string{"CWE-79", "CWE-80", "CWE-83", "CWE-87"}},
	{"impact.smuggling", []string{"CWE-93", "CWE-113", "CWE-444"}},
	{"impact.csrf", []string{"CWE-346", "CWE-352", "CWE-942", "CWE-1385"}},
	{"impact.password_guess", []string{"CWE-307", "CWE-521", "CWE-1391"}},
	{"impact.certificate", []string{"CWE-295", "CWE-296", "CWE-297", "CWE-298", "CWE-299", "CWE-599"}},
	{"impact.plaintext", []string{"CWE-256", "CWE-311", "CWE-312", "CWE-319", "CWE-522", "CWE-523"}},
	{"impact.leak", []string{"CWE-200", "CWE-201", "CWE-203", "CWE-208", "CWE-209", "CWE-212", "CWE-359", "CWE-497", "CWE-524", "CWE-532", "CWE-538", "CWE-548", "CWE-552", "CWE-598", "CWE-668", "CWE-922"}},
	{"impact.crypto", []string{"CWE-310", "CWE-326", "CWE-327", "CWE-328", "CWE-329", "CWE-330", "CWE-331", "CWE-335", "CWE-338", "CWE-340", "CWE-759", "CWE-760", "CWE-916", "CWE-1240", "CWE-1241"}},
	{"impact.race", []string{"CWE-362", "CWE-366", "CWE-367", "CWE-667"}},
	{"impact.dos", []string{"CWE-248", "CWE-369", "CWE-399", "CWE-400", "CWE-401", "CWE-404", "CWE-405", "CWE-407", "CWE-409", "CWE-410", "CWE-476", "CWE-617", "CWE-674", "CWE-754", "CWE-755", "CWE-770", "CWE-771", "CWE-772", "CWE-776", "CWE-789", "CWE-834", "CWE-835", "CWE-1284", "CWE-1333"}},
	{"impact.clickjacking", []string{"CWE-451", "CWE-1021"}},
	{"impact.redirect", []string{"CWE-601"}},
	{"impact.log", []string{"CWE-117", "CWE-150"}},
	{"impact.input", []string{"CWE-20", "CWE-74", "CWE-75", "CWE-90", "CWE-91", "CWE-116", "CWE-138", "CWE-184", "CWE-643", "CWE-652", "CWE-693", "CWE-707", "CWE-1236", "CWE-1286", "CWE-1287"}},
}

// Impact returns the locale key of what can happen. It is empty when no CWE is
// known here: the bot then shows f.Summary.
func Impact(f model.Finding) string {
	if malicious(f) {
		return impactMalicious
	}
	for _, impact := range impacts {
		if slices.ContainsFunc(f.CWEs, func(cwe string) bool { return slices.Contains(impact.cwes, cwe) }) {
			return impact.key
		}
	}
	return ""
}

func malicious(f model.Finding) bool { return slices.Contains(f.Reasons, assess.ReasonMalicious) }
