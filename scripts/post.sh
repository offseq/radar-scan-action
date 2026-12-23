# shellcheck shell=bash
# post <path> <body file> <response file>: prints the HTTP status, 000 when Radar gave no answer.
# Not curl --retry: it also repeats a 429, waiting out its Retry-After, which can be hours.
post() {
  local attempt status
  for attempt in 1 2 3; do
    # Radar's own proxy gives up after 120 s.
    status=$(curl -sS -o "$3" -w '%{http_code}' --connect-timeout 10 --max-time "${RADAR_MAX_TIME:-150}" -X POST "${RADAR_URL%/}$1" \
      -H @<(printf 'X-API-Key: %s\n' "$RADAR_API_KEY") -H 'Content-Type: application/json' --data-binary "@$2") || status=000
    case "$status" in 000|502|503|504) ;; *) break ;; esac
    [ "$attempt" = 3 ] || sleep $((attempt * ${RADAR_RETRY_DELAY:-5}))
  done
  echo "$status"
}
