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

{{/* Apiserver pod destination CIDRs as a JSON list of validated IPv4/IPv6
CIDRs. Accepts a list or Helm --set string form ([] / {} /
[10.0.0.0/8, fd00::/64] / CSV). Empty/nil list entries are skipped. Each
entry must be IPv4 (a.b.c.d/0..32, octets 0-255) or IPv6 (contains ':',
hex/dot/colon chars, /0..128); invalid type or entries fail the render. */}}
{{- define "weftplane-gateway.apiserverPodCIDRs" -}}
{{- $out := list -}}
{{- $raw := .Values.networkPolicy.apiserverPodCIDRs -}}
{{- $items := list -}}
{{- if kindIs "invalid" $raw -}}
{{- fail "weftplane-gateway: networkPolicy.apiserverPodCIDRs must be a list of IPv4/IPv6 CIDRs; set [] only with apiserverPodPorts: [] to omit" -}}
{{- else if kindIs "slice" $raw -}}
{{- $items = $raw -}}
{{- else if kindIs "map" $raw -}}
{{- if gt (len $raw) 0 -}}
{{- fail "weftplane-gateway: networkPolicy.apiserverPodCIDRs must be a list of IPv4/IPv6 CIDRs; got a non-empty map" -}}
{{- end -}}
{{- else if kindIs "string" $raw -}}
{{- $s := trim $raw -}}
{{- if eq $s "" -}}
{{- fail "weftplane-gateway: networkPolicy.apiserverPodCIDRs must be a list of IPv4/IPv6 CIDRs; empty string is not a valid list" -}}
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
{{- fail (printf "weftplane-gateway: networkPolicy.apiserverPodCIDRs must be a list of IPv4/IPv6 CIDRs, got %s" (kindOf $raw)) -}}
{{- end -}}
{{- range $item := $items -}}
{{- if not (kindIs "invalid" $item) -}}
{{- $s := trim (toString $item) -}}
{{- if ne $s "" -}}
{{- $parts := splitList "/" $s -}}
{{- if ne (len $parts) 2 -}}
{{- fail (printf "weftplane-gateway: networkPolicy.apiserverPodCIDRs entry %q must be an IPv4/IPv6 CIDR (address/prefix)" $s) -}}
{{- end -}}
{{- $addr := index $parts 0 -}}
{{- $prefix := index $parts 1 -}}
{{- if not (regexMatch "^[0-9]{1,3}$" $prefix) -}}
{{- fail (printf "weftplane-gateway: networkPolicy.apiserverPodCIDRs entry %q has an invalid prefix length" $s) -}}
{{- end -}}
{{- $bits := atoi $prefix -}}
{{- if contains ":" $addr -}}
{{- if or (not (regexMatch "^[0-9A-Fa-f:.]+$" $addr)) (eq $addr ":") -}}
{{- fail (printf "weftplane-gateway: networkPolicy.apiserverPodCIDRs entry %q is not a valid IPv6 CIDR" $s) -}}
{{- end -}}
{{- if gt $bits 128 -}}
{{- fail (printf "weftplane-gateway: networkPolicy.apiserverPodCIDRs entry %q has an IPv6 prefix out of range (0..128)" $s) -}}
{{- end -}}
{{- else -}}
{{- $octets := splitList "." $addr -}}
{{- if ne (len $octets) 4 -}}
{{- fail (printf "weftplane-gateway: networkPolicy.apiserverPodCIDRs entry %q is not a valid IPv4 CIDR" $s) -}}
{{- end -}}
{{- range $octet := $octets -}}
{{- if not (regexMatch "^[0-9]{1,3}$" $octet) -}}
{{- fail (printf "weftplane-gateway: networkPolicy.apiserverPodCIDRs entry %q is not a valid IPv4 CIDR" $s) -}}
{{- end -}}
{{- if gt (atoi $octet) 255 -}}
{{- fail (printf "weftplane-gateway: networkPolicy.apiserverPodCIDRs entry %q has an IPv4 octet out of range (0..255)" $s) -}}
{{- end -}}
{{- end -}}
{{- if gt $bits 32 -}}
{{- fail (printf "weftplane-gateway: networkPolicy.apiserverPodCIDRs entry %q has an IPv4 prefix out of range (0..32)" $s) -}}
{{- end -}}
{{- end -}}
{{- $out = append $out $s -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end }}
