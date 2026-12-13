require ["variables", "regex"]; set :lower "v" "${1}"; if header :regex "Subject" "^(?:a|b): ([0-9]+)$" { stop; }
