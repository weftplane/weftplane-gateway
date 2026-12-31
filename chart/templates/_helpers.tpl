{{/* Standard Helm helpers for the weftplane-gateway chart. */}}

{{- define "weftplane-gateway.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "weftplane-gateway.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{ include "weftplane-gateway.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "weftplane-gateway.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "weftplane-gateway.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "weftplane-gateway.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end }}

{{/* Apiserver pod ports as a JSON list of validated TCP ports (1-65535).
Accepts a list or Helm --set string form ([] / {} / [6443, 6444] / CSV /
"6443"). Nil list entries are skipped; empty, non-numeric, non-integer, or
out-of-range entries fail the render; falsey scalars (0, false, "") fail. */}}
{{- define "weftplane-gateway.apiserverPodPorts" -}}
{{- $out := list -}}
{{- $raw := .Values.networkPolicy.apiserverPodPorts -}}
{{- $items := list -}}
{{- if kindIs "invalid" $raw -}}
{{- fail "weftplane-gateway: networkPolicy.apiserverPodPorts must be a list of TCP ports (1-65535); set [] to omit" -}}
{{- else if kindIs "slice" $raw -}}
{{- $items = $raw -}}
{{- else if kindIs "map" $raw -}}
{{- if gt (len $raw) 0 -}}
{{- fail "weftplane-gateway: networkPolicy.apiserverPodPorts must be a list of TCP ports (1-65535); got a non-empty map" -}}
{{- end -}}
{{- else if kindIs "string" $raw -}}
{{- $s := trim $raw -}}
{{- if eq $s "" -}}
{{- fail "weftplane-gateway: networkPolicy.apiserverPodPorts must be a list of TCP ports (1-65535); empty string is not a valid list (set [] to omit)" -}}
{{- end -}}
{{- if and (hasPrefix "[" $s) (hasSuffix "]" $s) -}}
{{- $s = trim (trimSuffix "]" (trimPrefix "[" $s)) -}}
{{- else if and (hasPrefix "{" $s) (hasSuffix "}" $s) -}}
{{- $s = trim (trimSuffix "}" (trimPrefix "{" $s)) -}}
{{- end -}}
{{- range (splitList "," $s) -}}
{{- $p := trim . -}}
{{- if $p -}}
{{- $items = append $items $p -}}
{{- end -}}
{{- end -}}
{{- else -}}
{{- $items = list $raw -}}
{{- end -}}
{{- range $item := $items -}}
{{- if not (kindIs "invalid" $item) -}}
{{- $s := trim (toString $item) -}}
{{- if eq $s "" -}}
{{- fail "weftplane-gateway: networkPolicy.apiserverPodPorts entry is empty (must be a TCP port 1-65535)" -}}
{{- end -}}
{{- if not (regexMatch "^[0-9]+$" $s) -}}
{{- fail (printf "weftplane-gateway: networkPolicy.apiserverPodPorts entry %q is not a TCP port number (1-65535)" $s) -}}
{{- end -}}
{{- $i := atoi $s -}}
{{- if or (lt $i 1) (gt $i 65535) -}}
{{- fail (printf "weftplane-gateway: networkPolicy.apiserverPodPorts entry %q is out of range (must be 1-65535)" $s) -}}
{{- end -}}
{{- $out = append $out $i -}}
{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end }}

{{/* Validate a CIDR list and return it as a JSON list. Call with
(dict "raw" <value> "key" "<key name>" "rejectCatchAll" <bool>
"catchAllHint" "<text>"). Accepts a list or Helm --set string form
([] / {} / [10.0.0.0/8, fd00::/64] / CSV). Empty/nil list entries are
skipped. Entries must be strict IPv4 (four decimal octets 0-255, prefix
0..32) or IPv6 (1-4 hex-digit groups, at most one "::", exactly 8 groups
without "::" and fewer than 8 with it, prefix 0..128) with no whitespace
or zone. Catch-all means prefix length 0 for either family; with
rejectCatchAll it fails the render. */}}
{{- define "weftplane-gateway.cidrList" -}}
{{- $out := list -}}
{{- $raw := .raw -}}
{{- $key := .key -}}
{{- $items := list -}}
{{- if kindIs "invalid" $raw -}}
{{- fail (printf "weftplane-gateway: %s must be a list of IPv4/IPv6 CIDRs" $key) -}}
{{- else if kindIs "slice" $raw -}}
{{- $items = $raw -}}
{{- else if kindIs "map" $raw -}}
{{- if gt (len $raw) 0 -}}
{{- fail (printf "weftplane-gateway: %s must be a list of IPv4/IPv6 CIDRs; got a non-empty map" $key) -}}
{{- end -}}
{{- else if kindIs "string" $raw -}}
{{- $s := trim $raw -}}
{{- if eq $s "" -}}
{{- fail (printf "weftplane-gateway: %s must be a list of IPv4/IPv6 CIDRs; empty string is not a valid list" $key) -}}
{{- end -}}
{{- if and (hasPrefix "[" $s) (hasSuffix "]" $s) -}}
{{- $s = trim (trimSuffix "]" (trimPrefix "[" $s)) -}}
{{- else if and (hasPrefix "{" $s) (hasSuffix "}" $s) -}}
{{- $s = trim (trimSuffix "}" (trimPrefix "{" $s)) -}}
{{- end -}}
{{- range (splitList "," $s) -}}
{{- $p := trim . -}}
{{- if $p -}}
{{- $items = append $items $p -}}
{{- end -}}
{{- end -}}
{{- else -}}
{{- fail (printf "weftplane-gateway: %s must be a list of IPv4/IPv6 CIDRs, got %s" $key (kindOf $raw)) -}}
{{- end -}}
{{- range $item := $items -}}
{{- if not (kindIs "invalid" $item) -}}
{{- $s := toString $item -}}
{{- if ne $s "" -}}
{{- if not (regexMatch "^[0-9A-Fa-f:.]+/[0-9]{1,3}$" $s) -}}
{{- fail (printf "weftplane-gateway: %s entry %q must be an IPv4/IPv6 CIDR (address/prefix, no whitespace or zone)" $key $s) -}}
{{- end -}}
{{- $parts := splitList "/" $s -}}
{{- $addr := index $parts 0 -}}
{{- $prefix := index $parts 1 -}}
{{- $bits := atoi $prefix -}}
{{- if contains ":" $addr -}}
{{- if not (regexMatch "^[0-9A-Fa-f:]+$" $addr) -}}
{{- fail (printf "weftplane-gateway: %s entry %q is not a valid IPv6 CIDR" $key $s) -}}
{{- end -}}
{{- $halves := splitList "::" $addr -}}
{{- if gt (len $halves) 2 -}}
{{- fail (printf "weftplane-gateway: %s entry %q is not a valid IPv6 CIDR (at most one '::')" $key $s) -}}
{{- end -}}
{{- if eq (len $halves) 1 -}}
{{- $groups := splitList ":" $addr -}}
{{- if ne (len $groups) 8 -}}
{{- fail (printf "weftplane-gateway: %s entry %q is not a valid IPv6 CIDR (8 groups required without '::')" $key $s) -}}
{{- end -}}
{{- range $g := $groups -}}
{{- if not (regexMatch "^[0-9A-Fa-f]{1,4}$" $g) -}}
{{- fail (printf "weftplane-gateway: %s entry %q is not a valid IPv6 CIDR" $key $s) -}}
{{- end -}}
{{- end -}}
{{- else -}}
{{- $left := index $halves 0 -}}
{{- $right := index $halves 1 -}}
{{- $groups := list -}}
{{- if ne $left "" -}}
{{- $groups = concat $groups (splitList ":" $left) -}}
{{- end -}}
{{- if ne $right "" -}}
{{- $groups = concat $groups (splitList ":" $right) -}}
{{- end -}}
{{- range $g := $groups -}}
{{- if not (regexMatch "^[0-9A-Fa-f]{1,4}$" $g) -}}
{{- fail (printf "weftplane-gateway: %s entry %q is not a valid IPv6 CIDR" $key $s) -}}
{{- end -}}
{{- end -}}
{{- if ge (len $groups) 8 -}}
{{- fail (printf "weftplane-gateway: %s entry %q is not a valid IPv6 CIDR (fewer than 8 groups required with '::')" $key $s) -}}
{{- end -}}
{{- end -}}
{{- if gt $bits 128 -}}
{{- fail (printf "weftplane-gateway: %s entry %q has an IPv6 prefix out of range (0..128)" $key $s) -}}
{{- end -}}
{{- else -}}
{{- $octets := splitList "." $addr -}}
{{- if ne (len $octets) 4 -}}
{{- fail (printf "weftplane-gateway: %s entry %q is not a valid IPv4 CIDR" $key $s) -}}
{{- end -}}
{{- range $octet := $octets -}}
{{- if not (regexMatch "^[0-9]{1,3}$" $octet) -}}
{{- fail (printf "weftplane-gateway: %s entry %q is not a valid IPv4 CIDR" $key $s) -}}
{{- end -}}
{{- if gt (atoi $octet) 255 -}}
{{- fail (printf "weftplane-gateway: %s entry %q has an IPv4 octet out of range (0..255)" $key $s) -}}
{{- end -}}
{{- end -}}
{{- if gt $bits 32 -}}
{{- fail (printf "weftplane-gateway: %s entry %q has an IPv4 prefix out of range (0..32)" $key $s) -}}
{{- end -}}
{{- end -}}
{{- if and $.rejectCatchAll (eq $bits 0) -}}
{{- fail (printf "weftplane-gateway: %s entry %q is a catch-all CIDR (prefix length 0); pin narrower CIDRs%s" $key $s (default "" $.catchAllHint)) -}}
{{- end -}}
{{- $out = append $out $s -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end }}

{{/* Apiserver pod destination CIDRs (validated JSON list). */}}
{{- define "weftplane-gateway.apiserverPodCIDRs" -}}
{{- include "weftplane-gateway.cidrList" (dict "raw" .Values.networkPolicy.apiserverPodCIDRs "key" "networkPolicy.apiserverPodCIDRs" "rejectCatchAll" (not .Values.networkPolicy.apiserverAllowAny) "catchAllHint" " (use gateway.networkPolicy.apiserverAllowAny: true to permit catch-all entries)") -}}
{{- end }}

{{/* Provider API egress destination CIDRs (validated JSON list). */}}
{{- define "weftplane-gateway.providerEgressCIDRs" -}}
{{- include "weftplane-gateway.cidrList" (dict "raw" .Values.providerEgressCIDRs "key" "providerEgressCIDRs" "rejectCatchAll" (not .Values.providerEgressAllowAny) "catchAllHint" " (use providerEgressAllowAny: true for any-destination provider egress)") -}}
{{- end }}

{{/* Single CIDR validation for networkPolicy.apiServerCIDR. */}}
{{- define "weftplane-gateway.apiServerCIDR" -}}
{{- $out := include "weftplane-gateway.cidrList" (dict "raw" (list .Values.networkPolicy.apiServerCIDR) "key" "networkPolicy.apiServerCIDR" "rejectCatchAll" (not .Values.networkPolicy.apiserverAllowAny) "catchAllHint" " (use gateway.networkPolicy.apiserverAllowAny: true to permit catch-all entries)") | fromJsonArray -}}
{{- first $out -}}
{{- end }}

{{/* Image reference: repository@digest when image.digest is set (fail on a
malformed digest), otherwise repository:tag (tag defaults to v<appVersion>). */}}
{{- define "weftplane-gateway.image" -}}
{{- $digest := .Values.image.digest -}}
{{- if $digest -}}
{{- if not (kindIs "string" $digest) -}}
{{- fail (printf "weftplane-gateway: image.digest must be a string of the form sha256:<64 hex>, got %s" (kindOf $digest)) -}}
{{- end -}}
{{- $d := trim $digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $d) -}}
{{- fail (printf "weftplane-gateway: image.digest %q is malformed; expected sha256:<64 lowercase hex>" $d) -}}
{{- end -}}
{{- printf "%s@%s" .Values.image.repository $d -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default (printf "v%s" .Chart.AppVersion)) -}}
{{- end -}}
{{- end }}
