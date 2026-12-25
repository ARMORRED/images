# Settings and checks of the locked tier, read by docker-entrypoint.sh.
#
# The settings go on the server command line, which neither the configuration files of the
# data directory nor ALTER SYSTEM override. Options that the operator gives follow them
# and take precedence. A configuration file of the operator with another value stops the
# start.
armorred_settings=(
	-c hba_file=/etc/armorred/pg_hba.conf
	# With -c ssl=off the hostssl rules of hba_file still refuse plain text.
	-c ssl=on
	-c ssl_cert_file=/run/secrets/server.crt
	-c ssl_key_file=/run/secrets/server.key
	-c ssl_min_protocol_version=TLSv1.3
	-c password_encryption=scram-sha-256
	# Cost of guessing a password from a stolen verifier.
	-c scram_iterations=600000
	# A client that does not log in frees its connection slot.
	-c authentication_timeout=10s
	# New passwords are checked, and each failed login is delayed.
	-c shared_preload_libraries=passwordcheck,auth_delay
	-c auth_delay.milliseconds=1000
	# A file written by a session cannot make the server run a command.
	-c archive_command=
	-c restore_command=
	-c archive_cleanup_command=
	-c recovery_end_command=
	-c ssl_passphrase_command=
	# A setting of a session cannot make the server write or read another file.
	-c logging_collector=off
	-c log_directory=log
	-c external_pid_file=/run/postgresql/postmaster.pid
	-c ident_file=/dev/null
)

# Refuses to start over access rules that the operator wrote and the image rules replace.
# Without -c hba_file= the server would read another file: it may hold only the rules that
# initdb and the entrypoint write. Arguments: the options of the operator.
armorred_verify_ignored_rules() {
	local arg name file line words network=''
	for arg; do
		name="${arg,,}"
		name="${name#-c}"
		name="${name#--}"
		case "${name//-/_}" in
			hba_file=*) return ;;
		esac
	done
	# The server itself says which file its configuration names.
	if ! file="$(postgres -C hba_file "$@")" || [ ! -f "$file" ] || [ ! -r "$file" ]; then
		echo >&2 "error: the access rules in '$file' cannot be read; give them with -c hba_file=<path>," \
			"or keep the rules of the image with -c hba_file=/etc/armorred/pg_hba.conf"
		exit 1
	fi
	local method='(trust|peer|ident|password|md5|scram-sha-256)'
	local own="^(local (all|replication) all|host (all|replication) all (127\.0\.0\.1/32|::1/128)) $method\$"
	while IFS= read -r line || [ -n "$line" ]; do
		line="${line%$'\r'}"
		# A line that continues on the next one is not a line these programs write.
		if [[ "$line" != *\\ ]]; then
			read -r -a words <<< "${line%%#*}"
			line="${words[*]}"
			[ -n "$line" ] || continue
			[[ "$line" =~ $own ]] && continue
			if [[ "$line" =~ ^host\ all\ all\ all\ $method$ ]]; then
				network=1
				continue
			fi
		fi
		network=''
		break
	done < "$file"
	# Without the rule of the entrypoint for every address, the file limits who connects.
	if [ -z "$network" ]; then
		echo >&2 "error: the access rules in '$file' would not apply, this image reads" \
			"/etc/armorred/pg_hba.conf; give -c hba_file=$file to use yours, or" \
			"-c hba_file=/etc/armorred/pg_hba.conf to keep the rules of the image"
		exit 1
	fi
}

# Value of a setting from the options and the configuration file alone. The data directory
# named last does not exist, so postgresql.auto.conf is not read: a value of ALTER SYSTEM
# hides nothing of the file. Arguments: the setting, the options of the server.
armorred_value() {
	local name="$1" errors
	shift
	set -- -C "$name" "$@" -c data_directory=/nonexistent
	postgres "$@" 2> /dev/null && return
	errors="$(postgres "$@" 2>&1)"
	# A setting of a module has no value until something gives one.
	[[ "$errors" == *"unrecognized configuration parameter \"$name\""* ]] && return
	echo >&2 "$errors"
	echo >&2 "error: the value of $name cannot be read from the configuration"
	return 1
}

# Refuses to start over a pinned setting that a configuration file of the operator gives
# another value: the command line of the image would replace it without a word. A value
# that the operator gives as an option applies. hba_file has a check of its own. The value of
# the file is not printed: a command can hold a password, and the container log is stored.
# Arguments: the options of the operator.
armorred_verify_ignored_settings() {
	local setting name file unset_value pinned replaced=''
	for setting in "${armorred_settings[@]}"; do
		case "$setting" in -c | hba_file=*) continue ;; esac
		name="${setting%%=*}"
		file="$(armorred_value "$name" "$@")" || exit 1
		unset_value="$(armorred_value "$name" "$@" -c config_file=/dev/null)" || exit 1
		# The file does not decide the value: it says nothing, or an option replaces it.
		[ "$file" != "$unset_value" ] || continue
		pinned="$(armorred_value "$name" "$@" -c config_file=/dev/null -c "$setting")" || exit 1
		# The server keeps these two as written.
		case "$name" in
			shared_preload_libraries) [ "${file// /}" != "$pinned" ] || continue ;;
			auth_delay.milliseconds) [[ "$file" != @(1s|1000ms) ]] || continue ;;
		esac
		[ "$file" != "$pinned" ] || continue
		replaced+="  $name is '$pinned' in this image"$'\n'
	done
	if [ -n "$replaced" ]; then
		echo >&2 "error: your configuration file gives these settings other values, which would not apply:"
		printf >&2 '%s' "$replaced"
		echo >&2 "give each one with -c name=value to use your value, or remove it from the file" \
			"(or from a file it includes) to keep the one of the image"
		exit 1
	fi
}

# Refuses a weak superuser login before a data directory is created, and stores the
# superuser password with the iteration count of the server.
armorred_verify_authentication() {
	case "$POSTGRES_HOST_AUTH_METHOD" in
		'' | scram-sha-256) ;;
		*)
			echo >&2 "error: this image authenticates with scram-sha-256 only; remove POSTGRES_HOST_AUTH_METHOD"
			exit 1
			;;
	esac
	if [ -n "$POSTGRES_PASSWORD" ] && [ "${#POSTGRES_PASSWORD}" -lt 8 ]; then
		echo >&2 "error: POSTGRES_PASSWORD needs at least 8 characters"
		exit 1
	fi
	# initdb does not get the options of the server command line.
	POSTGRES_INITDB_ARGS="--set=scram_iterations=600000 $POSTGRES_INITDB_ARGS"
}

# The server needs a certificate and a key. Without them the initialisation would stop
# half way, so they are checked first. Arguments: the server command; the last option wins.
armorred_verify_certificate() {
	local arg certificate='' key=''
	for arg; do
		case "$arg" in
			*ssl_cert_file=*) certificate="${arg#*ssl_cert_file=}" ;;
			*ssl_key_file=*) key="${arg#*ssl_key_file=}" ;;
		esac
	done
	for arg in "$certificate" "$key"; do
		if [[ "$arg" == /* && ! -r "$arg" ]]; then
			echo >&2 "error: TLS is required and $arg is not readable; mount the server certificate and key there"
			exit 1
		fi
	done
}
