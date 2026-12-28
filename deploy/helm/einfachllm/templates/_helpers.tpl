{{/* Expand the name of the chart. */}}
{{- define "einfachllm.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Fully qualified app name. */}}
{{- define "einfachllm.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "einfachllm.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Common labels. */}}
{{- define "einfachllm.labels" -}}
helm.sh/chart: {{ include "einfachllm.chart" . }}
{{ include "einfachllm.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Selector labels. */}}
{{- define "einfachllm.selectorLabels" -}}
app.kubernetes.io/name: {{ include "einfachllm.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* ServiceAccount name. */}}
{{- define "einfachllm.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "einfachllm.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Name of the Secret to consume (chart-managed or pre-existing). */}}
{{- define "einfachllm.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else -}}
{{- printf "%s-secrets" (include "einfachllm.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/*
The bundled PostgreSQL (templates/postgresql.yaml). The Service keeps the name
the Bitnami subchart gave it before chart 0.3.0, so a DATABASE_URL in an
operator-managed Secret stays valid; the StatefulSet has another name because
Kubernetes refuses to change the old one's volume and selector.
*/}}
{{- define "einfachllm.postgresql.serviceName" -}}
{{- printf "%s-postgresql" .Release.Name -}}
{{- end -}}

{{- define "einfachllm.postgresql.statefulSetName" -}}
{{- printf "%s-postgres" .Release.Name -}}
{{- end -}}

{{- define "einfachllm.postgresql.selectorLabels" -}}
app.kubernetes.io/name: postgresql
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: database
{{- end -}}

{{- define "einfachllm.postgresql.labels" -}}
helm.sh/chart: {{ include "einfachllm.chart" . }}
{{ include "einfachllm.postgresql.selectorLabels" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "einfachllm.postgresql.checkPassword" -}}
{{- if or (empty .Values.postgresql.auth.password) (eq (toString .Values.postgresql.auth.password) "einfachllm") -}}
{{- fail "postgresql.auth.password must be set to a strong password (not empty or 'einfachllm') when postgresql.enabled=true" -}}
{{- end -}}
{{- end -}}

{{/*
DATABASE_URL DSN: the bundled PostgreSQL's Service when it is enabled, otherwise
externalDatabase.url is required.
*/}}
{{- define "einfachllm.databaseUrl" -}}
{{- if .Values.postgresql.enabled -}}
{{- include "einfachllm.postgresql.checkPassword" . -}}
{{- $user := .Values.postgresql.auth.username | toString | urlquery | replace "+" "%20" -}}
{{- $password := .Values.postgresql.auth.password | toString | urlquery | replace "+" "%20" -}}
{{- printf "postgresql://%s:%s@%s:5432/%s" $user $password (include "einfachllm.postgresql.serviceName" .) .Values.postgresql.auth.database -}}
{{- else -}}
{{- required "externalDatabase.url is required when postgresql.enabled=false" .Values.externalDatabase.url -}}
{{- end -}}
{{- end -}}
