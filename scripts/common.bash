source config.mak
source scripts/vmm.bash

function for_each_unittest()
{
	local unittests="$1"
	local cmd="$2"
	local testname
	local smp
	local kernel
	local test_args
	local opts
	local groups
	local arch
	local machine
	local check
	local accel
	local timeout
	local test_target
	local rematch
	local raw
	local current
	local value

	# shellcheck disable=SC2155
	local params_name=$(vmm_unittest_params_name)

	exec {fd}<"$unittests"

	while IFS= read -r -u $fd raw; do
		read -r line <<<"$raw"
		# parse in the same order as the Python configparser: detect comments
		# and blanks first, then continuation by indentation, then section
		# headers, then individual keys.
		case "$line" in
		"" | \#*)
			current=""
			continue
			;;
		esac

		case "$raw" in
		[[:blank:]]*)
			# Append continuation lines to the previous key, joined by a space.
			[ -n "$current" ] && eval "$current=\"\$$current \$line\""
			continue
			;;
		esac

		if [[ "$line" =~ ^\[(.*)\]$ ]]; then
			rematch=${BASH_REMATCH[1]}
			if [ -n "${testname}" ]; then
				$(arch_cmd) "$cmd" "$testname" "$groups" "$smp" "$kernel" "$test_args" "$opts" "$arch" "$machine" "$check" "$accel" "$timeout" "$test_target"
			fi
			testname=$rematch
			smp="$(vmm_optname_nr_cpus) 1"
			kernel=""
			# Intentionally don't use -append if test_args is empty
			# because qemu interprets the first word after
			# -append as a kernel parameter instead of a command
			# line option.
			test_args=""
			opts="$(vmm_default_opts)"
			groups=""
			arch=""
			machine=""
			check=""
			accel=""
			timeout=""
			test_target=""
			continue
		fi

		# value *is* used below via eval
		# shellcheck disable=SC2034
		if [[ $line =~ ^file\ *=\ *(.*)$ ]]; then
			current=kernel
			value=$TEST_DIR/${BASH_REMATCH[1]}
		elif [[ $line =~ ^smp\ *=\ *(.*)$ ]]; then
			current=smp
			value="$(vmm_optname_nr_cpus) ${BASH_REMATCH[1]}"
		elif [[ $line =~ ^test_args\ *=\ *(.*)$ ]]; then
			current=test_args
			value="$(vmm_optname_args) ${BASH_REMATCH[1]}"
		elif [[ $line =~ ^($params_name)\ *=\ *(.*)$ ]]; then
			current=opts
			value="$(vmm_default_opts) ${BASH_REMATCH[2]}"
		elif [[ $line =~ ^groups\ *=\ *(.*)$ ]]; then
			current=groups
			value=${BASH_REMATCH[1]}
		elif [[ $line =~ ^arch\ *=\ *(.*)$ ]]; then
			current=arch
			value=${BASH_REMATCH[1]}
		elif [[ $line =~ ^machine\ *=\ *(.*)$ ]]; then
			current=machine
			value=${BASH_REMATCH[1]}
		elif [[ $line =~ ^check\ *=\ *(.*)$ ]]; then
			current=check
			value=${BASH_REMATCH[1]}
		elif [[ $line =~ ^target\ *=\ *(.*)$ ]]; then
			current=test_target
			value=${BASH_REMATCH[1]}
		elif [[ $line =~ ^accel\ *=\ *(.*)$ ]]; then
			current=accel
			value=${BASH_REMATCH[1]}
		elif [[ $line =~ ^timeout\ *=\ *(.*)$ ]]; then
			current=timeout
			value=${BASH_REMATCH[1]}
		else
			# ignore
			current=""
			continue
		fi
		[ -n "$current" ] && eval "$current=\$value"
	done
	if [ -n "${testname}" ]; then
		$(arch_cmd) "$cmd" "$testname" "$groups" "$smp" "$kernel" "$test_args" "$opts" "$arch" "$machine" "$check" "$accel" "$timeout" "$test_target"
	fi
	exec {fd}<&-
}

function arch_cmd()
{
	[ "${ARCH_CMD}" ] && echo "${ARCH_CMD}"
}

# The current file has to be the only file sourcing the arch helper
# file. Shellcheck can't follow this so help it out. There doesn't appear to be a
# way to specify multiple alternatives, so we will have to rethink this if things
# get more complicated.
ARCH_FUNC=scripts/${ARCH}/func.bash
if [ -f "${ARCH_FUNC}" ]; then
# shellcheck source=scripts/s390x/func.bash
	source "${ARCH_FUNC}"
fi
