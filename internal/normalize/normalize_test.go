package normalize

import (
	"bytes"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/Anamnesis/internal/car"
	"github.com/Get-Sybers/Anamnesis/internal/carmodel"
	"github.com/Get-Sybers/Anamnesis/internal/value"
)

// procRec mirrors tests/test_car_pipeline.py::_proc's raw record.
func procRec(pid, ppid, offset int, name string, path any, ts string) car.Record {
	return car.Record{
		"Offset": offset, "Guid": "proc-" + hexs(offset), "PID": pid, "PPID": ppid,
		"ImageFileName": name, "Path": path, "CommandLine": "c",
		"ParentPath": nil, "CreateTime": ts, "DllCount": 0,
		"LoadedDlls": nil, "Hidden": false,
	}
}

func hexs(n int) string {
	const d = "0123456789abcdef"
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{d[n&0xf]}, b...)
		n >>= 4
	}
	return string(b)
}

func str(ev car.Event, k string) string { return value.Str(ev[k]) }
func i64(ev car.Event, k string) int64  { n, _ := value.Int(ev[k]); return n }

func TestNormalizeProcessExeIsBasename(t *testing.T) {
	ev := Normalize("windows.anamnesis.processes", procRec(10, 4, 0xabc, "x.exe", `C:\dir\x.exe`, "2020-01-01T00:00:10+00:00"))
	if str(ev, "car_object") != "process" || str(ev, "car_action") != "create" {
		t.Fatalf("object/action: %v/%v", ev["car_object"], ev["car_action"])
	}
	if str(ev, "guid") != "proc-abc" {
		t.Errorf("guid = %v", ev["guid"])
	}
	if str(ev, "exe") != "x.exe" || str(ev, "image_path") != `C:\dir\x.exe` {
		t.Errorf("exe=%v image_path=%v", ev["exe"], ev["image_path"])
	}
}

func TestNormalizeEpochSentinelTimestampDropped(t *testing.T) {
	ev := Normalize("windows.thrdscan", car.Record{
		"Offset": 1, "PID": 4, "TID": 8, "CreateTime": "1601-01-01T00:00:00+00:00"})
	if ev["timestamp"] != nil {
		t.Errorf("timestamp = %v, want nil", ev["timestamp"])
	}
	if str(ev, "guid") != "thread-1" || i64(ev, "owning_pid") != 4 {
		t.Errorf("guid=%v owning_pid=%v", ev["guid"], ev["owning_pid"])
	}
}

func TestNormalizeRegistryUserFromHiveAndAction(t *testing.T) {
	ev := Normalize("windows.anamnesis.registry", car.Record{
		"Hive": `\??\C:\Users\alice\NTUSER.DAT`, "Key": `Software\Run`,
		"ValueName": "x", "ValueData": "y", "ValueType": "REG_SZ", "LastWrite": "2020-01-02"})
	if str(ev, "car_action") != "value_edit" || str(ev, "user") != "alice" {
		t.Errorf("action=%v user=%v", ev["car_action"], ev["user"])
	}
}

func TestNormalizeUnmappedPluginReturnsNil(t *testing.T) {
	if Normalize("windows.info", car.Record{"Variable": "Is64Bit"}) != nil {
		t.Error("unmapped plugin should normalize to nil")
	}
}

func TestNetscanListenerIsSocketConnectionIsFlow(t *testing.T) {
	listener := Normalize("windows.netscan", car.Record{
		"Offset": 7, "Proto": "TCPv4", "LocalAddr": "0.0.0.0", "LocalPort": 3389,
		"ForeignAddr": "0.0.0.0", "ForeignPort": 0, "State": "LISTENING",
		"PID": 10, "Owner": "svchost.exe", "Created": "2020-01-01T00:01:00+00:00"})
	if str(listener, "car_object") != "socket" || str(listener, "car_action") != "listen" {
		t.Fatalf("listener object/action: %v/%v", listener["car_object"], listener["car_action"])
	}
	if i64(listener, "local_port") != 3389 || str(listener, "protocol") != "TCP" || str(listener, "family") != "ipv4" {
		t.Errorf("listener port=%v proto=%v family=%v", listener["local_port"], listener["protocol"], listener["family"])
	}
	conn := Normalize("windows.netscan", car.Record{
		"Offset": 8, "Proto": "TCPv6", "LocalAddr": "::1", "LocalPort": 5000,
		"ForeignAddr": "2001:db8::5", "ForeignPort": 443, "State": "ESTABLISHED",
		"PID": 10, "Owner": "x.exe", "Created": "2020-01-01T00:01:01+00:00"})
	if str(conn, "car_object") != "flow" || str(conn, "transport_protocol") != "TCP" {
		t.Errorf("conn object=%v transport=%v", conn["car_object"], conn["transport_protocol"])
	}
	if str(conn, "start_time") != "2020-01-01T00:01:01+00:00" {
		t.Errorf("start_time = %v", conn["start_time"])
	}
}

func TestRegistryDefaultValueKeepsItsGuid(t *testing.T) {
	ev := Normalize("windows.anamnesis.registry", car.Record{
		"Hive": "SOFTWARE", "Key": `Microsoft\Windows\Run`, "ValueName": "",
		"ValueData": "x", "ValueType": "REG_SZ", "LastWrite": "2020-01-02"})
	if str(ev, "guid") != `registry-SOFTWARE-Microsoft\Windows\Run-` {
		t.Errorf("guid = %q", ev["guid"])
	}
}

func TestProcessImagePathNeverABareName(t *testing.T) {
	ev := Normalize("windows.anamnesis.processes", procRec(10, 4, 0xa, "truncatedname14", nil, "2020-01-01T00:00:10+00:00"))
	if ev["image_path"] != nil {
		t.Errorf("image_path = %v, want nil", ev["image_path"])
	}
	if str(ev, "exe") != "truncatedname14" {
		t.Errorf("exe = %v", ev["exe"])
	}
}

func TestThreadStartModuleNeverMixedSource(t *testing.T) {
	ev := Normalize("windows.anamnesis.threads", car.Record{
		"Offset": 1, "PID": 10, "TID": 7, "CreateTime": "2020-01-01T00:00:20+00:00",
		"Win32StartAddress": 0xBAD, "Win32StartPath": nil,
		"StartAddress": 0x100, "StartPath": `\Windows\System32\ntdll.dll`})
	if i64(ev, "start_address") != 0xBAD {
		t.Errorf("start_address = %v", ev["start_address"])
	}
	if ev["start_module"] != nil {
		t.Errorf("start_module = %v, want nil", ev["start_module"])
	}
	nat := ev["_native"].(map[string]any)
	if nat["StartPath"] != `\Windows\System32\ntdll.dll` {
		t.Errorf("native StartPath = %v", nat["StartPath"])
	}
}

func TestProcessEnvVarsAndThreadStartFunctionMapped(t *testing.T) {
	p := Normalize("windows.anamnesis.processes", car.Record{
		"Offset": 0xa, "Guid": "proc-a", "PID": 10, "PPID": 4,
		"ImageFileName": "x.exe", "Path": `C:\x.exe`, "CommandLine": "c",
		"ParentPath": nil, "CreateTime": "2020-01-01T00:00:10+00:00",
		"DllCount": 0, "LoadedDlls": nil, "Hidden": false, "Sid": nil,
		"User": nil, "LogonId": nil, "Cwd": `C:\Users\x`,
		"IntegrityLevel": "high", "EnvVars": `PATH=C:\; TEMP=C:\Temp`})
	if str(p, "env_vars") != `PATH=C:\; TEMP=C:\Temp` {
		t.Errorf("env_vars = %v", p["env_vars"])
	}
	tr := Normalize("windows.anamnesis.threads", car.Record{
		"Offset": 1, "OwnerOffset": 0xa, "PID": 10, "TID": 7,
		"CreateTime":        "2020-01-01T00:00:20+00:00",
		"Win32StartAddress": 0x140, "Win32StartPath": `\Windows\System32\mssrch.dll`,
		"Win32StartFunction": "DllCanUnloadNow+0x10",
		"StartPath":          `\Windows\System32\ntdll.dll`, "StartFunction": "RtlUserThreadStart"})
	if str(tr, "start_function") != "DllCanUnloadNow+0x10" {
		t.Errorf("start_function = %v", tr["start_function"])
	}
	if str(tr, "start_module") != `\Windows\System32\mssrch.dll` {
		t.Errorf("start_module = %v", tr["start_module"])
	}
	nat := tr["_native"].(map[string]any)
	if nat["StartFunction"] != "RtlUserThreadStart" {
		t.Errorf("native StartFunction = %v", nat["StartFunction"])
	}
}

func TestAccessEventNormalizesInitiatorAndTargetGuids(t *testing.T) {
	a := Normalize("windows.anamnesis.access", car.Record{
		"OwnerOffset": 0xa, "PID": 10, "ProcessName": "csrss.exe", "HandleValue": 756,
		"GrantedAccess": 0x1FFFFF, "TargetOffset": 0xb, "TargetPid": 996, "TargetName": "svchost.exe"})
	if str(a, "car_object") != "process" || str(a, "car_action") != "access" {
		t.Fatalf("object/action: %v/%v", a["car_object"], a["car_action"])
	}
	if str(a, "guid") != "proc-a" || str(a, "target_guid") != "proc-b" {
		t.Errorf("guid=%v target_guid=%v", a["guid"], a["target_guid"])
	}
}

func TestAnamnesisFilesGuidIsTheFileObject(t *testing.T) {
	f1 := Normalize("windows.anamnesis.files", car.Record{
		"OwnerOffset": 0xa, "PID": 10, "ProcessName": "x.exe", "HandleValue": 4,
		"FileObjectOffset": 0xF11E, "Path": `\Device\HarddiskVolume2\secret.docx`, "GrantedAccess": 3})
	f2 := Normalize("windows.anamnesis.files", car.Record{
		"OwnerOffset": 0xb, "PID": 11, "ProcessName": "y.exe", "HandleValue": 8,
		"FileObjectOffset": 0xF11E, "Path": `\Device\HarddiskVolume2\secret.docx`, "GrantedAccess": 1})
	// The guid IS the FILE_OBJECT: one identity per kernel object, however many
	// processes hold a handle — each holder is its own access event via owning_*.
	if str(f1, "guid") != str(f2, "guid") || str(f1, "guid") != "file-f11e" {
		t.Errorf("files guid must be the FILE_OBJECT alone (file-<hex>): %v vs %v", f1["guid"], f2["guid"])
	}
	if str(f1, "car_action") != "access" {
		t.Errorf("a held handle is file/access, got %v", f1["car_action"])
	}
	if f1["owning_pid"] == f2["owning_pid"] {
		t.Errorf("holders must stay distinct events: both owning_pid=%v", f1["owning_pid"])
	}
	if str(f1, "file_name") != "secret.docx" || i64(f1, "pid") != 10 {
		t.Errorf("file_name=%v pid=%v", f1["file_name"], f1["pid"])
	}
}

// A map can only name what the CAR model has. The committed table is checked as
// it loads (the package would not start otherwise); these are the refusals.
func TestAMapNamesOnlyWhatTheModelHas(t *testing.T) {
	good := func() *carMap {
		return &carMap{object: "process", action: "create", props: map[string]src{"exe": field("a"), "parent_guid": field("b")}}
	}
	if err := good().check(); err != nil {
		t.Fatalf("a sound map: %v", err)
	}
	object, action, prop := good(), good(), good()
	object.object = "proces"
	action.action = "creat"
	prop.props["command_lin"] = field("c")
	for _, c := range []struct {
		m    *carMap
		want string
	}{
		{object, `no object "proces"`},
		{action, `no action "creat" for process`},
		{prop, `no property "command_lin" for process`},
		{&carMap{variants: []variant{{m: good()}, {m: prop}}}, `no property "command_lin"`},
		{&carMap{variants: []variant{{m: good()}}, def: action}, `no action "creat"`},
	} {
		if err := c.m.check(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("check() = %v, want an error that says %s", err, c.want)
		}
	}
}

// everyField has a value for each field that a map reads, so that one record
// goes through every map. Names and command lines are the evidence's own.
const everyField = `{"Guid":"proc-a","Offset":10,"OwnerOffset":18446738026414687584,"PID":10,"PPID":4,"TID":7,
"ImageFileName":"x.exe","Path":"C:\\dir\\x.exe","CommandLine":"x.exe -k","ParentPath":"C:\\y.exe",
"CreateTime":"2020-01-01T00:00:10Z","ExitTime":"2020-01-01T00:00:20Z","LoadTime":"2020-01-01T00:00:11Z","UnloadTime":null,"UnloadRaw":0,
"Base":2147352576,"Win32StartAddress":320,"Win32StartPath":"\\Windows\\System32\\ntdll.dll","Name":"svc",
"Proto":"TCPv4","LocalAddr":"10.0.0.2","LocalPort":5000,"ForeignAddr":"1.2.3.4","ForeignPort":443,"State":"ESTABLISHED","Created":"2020-01-01T00:01:00Z",
"Binary":null,"Binary (Registry)":"\"C:\\Program Files\\S\u00fcd\\Svc.EXE\" -k netsvcs","FileObjectOffset":61726,"TargetOffset":11,
"Hive":"\\??\\C:\\Users\\alice\\NTUSER.DAT","Key":"Software\\Run","ValueName":"","ValueData":"y","LastWrite":"1601-01-01T00:00:00Z",
"Record Number":5,"Attribute Type":"FILE_NAME","Filename":"a.tar.GZ","LogonId":"0x338f0","Session ID":1,"User Name":"HOST\\alice","Create Time":"2020-01-01"}`

// FuzzNormalize: every record of every mapped plugin becomes one event of the
// model, the same each time. Its time is one the record has, or none, and what
// has no home in the model is kept as it was.
func FuzzNormalize(f *testing.F) {
	plugins := slices.Sorted(maps.Keys(mappings))
	for i := range plugins {
		f.Add(uint8(i), []byte(everyField))
	}
	f.Add(uint8(slices.Index(plugins, "windows.netstat")), []byte(`{"Proto":"UDPv6","LocalAddr":"::","LocalPort":53,"State":"LISTENING","PID":10}`))
	f.Add(uint8(slices.Index(plugins, "windows.anamnesis.threads")), []byte(`{"Offset":[1],"CreateTime":{},"Win32StartPath":true}`)) // no collector writes that
	f.Fuzz(func(t *testing.T, which uint8, raw []byte) {
		var rec car.Record
		dec := json.NewDecoder(bytes.NewReader(raw)) // as the pipeline reads a collector's output
		dec.UseNumber()
		if dec.Decode(&rec) != nil {
			return
		}
		plugin := plugins[int(which)%len(plugins)]
		ev := Normalize(plugin, rec)
		if again := Normalize(plugin, rec); !reflect.DeepEqual(ev, again) {
			t.Fatalf("%s: once %v, then %v", plugin, ev, again)
		}
		object := str(ev, "car_object")
		if action, ok := ev["car_action"].(string); !slices.Contains(carmodel.Objects(), object) || ok && !slices.Contains(carmodel.Actions(object), action) {
			t.Errorf("%s: the model has no %s/%v", plugin, object, ev["car_action"])
		}
		if ts := ev["timestamp"]; ts != nil && (value.IsBlank(ts) || reEpochZero.MatchString(str(ev, "timestamp")) ||
			!slices.ContainsFunc(slices.Collect(maps.Values(rec)), func(v any) bool { return value.Str(v) == ts })) {
			t.Errorf("%s: the time %q", plugin, ts)
		}
		for name, v := range ev["_native"].(map[string]any) {
			if !reflect.DeepEqual(v, rec[name]) {
				t.Errorf("%s: %s is %v in the record, %v is kept", plugin, name, rec[name], v)
			}
		}
	})
}

// FuzzTextSources: what a resolver takes out of a path, a command line or a
// protocol is a part of that text, cut where it says.
func FuzzTextSources(f *testing.F) {
	for _, s := range []string{
		`"C:\Program Files\Svc\svc.exe" -k netsvcs`, `C:\Windows\System32\svchost.EXE -k netsvcs`, `\SystemRoot\drivers\a.sys`,
		`\??\C:\Users\İstanbul\NTUSER.DAT`, `C:\Süd\x.exe /a`, `C:\İstanbul\ȺȺ.exe`, `TCPv4`, `udpV6`, "\u212Av4", `-`, `"`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		take := func(marker func(src) src) string {
			got, _ := marker(field("text")).resolve(car.Record{"text": text}).(string)
			return got
		}
		if got := take(basename); !strings.HasSuffix(text, got) || strings.ContainsAny(got, `\/`) {
			t.Errorf("basename of %q = %q", text, got)
		}
		if got := take(ext); got != "" && !strings.HasSuffix(strings.ToLower(text), "."+got) || strings.ContainsAny(got, `.\/`) {
			t.Errorf("extension of %q = %q", text, got)
		}
		if got := take(userFromHive); got != "" && !strings.Contains(text, `\`+got+`\`) {
			t.Errorf("user of %q = %q", text, got)
		}
		if got := take(transport); !strings.HasPrefix(strings.ToUpper(text), got) {
			t.Errorf("protocol of %q = %q", text, got)
		}
		if got := take(family); got != "" && (got != "ipv4" && got != "ipv6" || text[len(text)-1] != got[3]) {
			t.Errorf("address family of %q = %q", text, got)
		}

		got, command := take(exePath), strings.TrimSpace(text)
		if quoted, ok := strings.CutPrefix(command, `"`); ok {
			if !strings.HasPrefix(quoted, got) || strings.Contains(got, `"`) {
				t.Errorf("executable of %q = %q", text, got)
			}
			return
		}
		want, _, _ := strings.Cut(command, " ")
		for i := range len(command) - 3 {
			if strings.EqualFold(command[i:i+4], ".exe") {
				want = command[:i+4]
				break
			}
		}
		if got != want && !value.IsBlank(text) {
			t.Errorf("executable of %q = %q, want %q", text, got, want)
		}
	})
}
