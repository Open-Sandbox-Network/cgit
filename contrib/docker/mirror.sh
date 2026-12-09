#!/bin/sh
set -u

github_org=$1
repos_dir=$2
tab=$(printf '\t')

if [ -n "${CGIT_GITHUB_TOKEN:-}" ]; then
	set -- -H "Authorization: Bearer $CGIT_GITHUB_TOKEN"
else
	set --
fi

repository_list=$(curl -fsS --max-time 30 --max-filesize 5000000 "$@" \
	-H 'Accept: application/vnd.github+json' \
	"https://api.github.com/orgs/$github_org/repos?type=public&per_page=100") || {
	echo "mirror: could not list the repositories of $github_org" >&2
	exit 0
}

printf '%s' "$repository_list" |
	jq -r '.[] | select(.private == false) | [.name, .clone_url, (.description // "")] | @tsv' |
	while IFS=$tab read -r name clone_url description; do
		case $name in '' | .* | *[!A-Za-z0-9._-]*) continue ;; esac
		case $clone_url in "https://github.com/$github_org/$name.git") ;; *) continue ;; esac
		target="$repos_dir/$name.git"
		incoming="$repos_dir/.incoming-$name"
		if [ -d "$target" ]; then
			timeout 300 git -C "$target" fetch --quiet --prune origin ||
				echo "mirror: could not update $name" >&2
		else
			rm -rf "$incoming"
			if timeout 900 git clone --quiet --mirror "$clone_url" "$incoming"; then
				mv "$incoming" "$target"
			else
				rm -rf "$incoming"
				echo "mirror: could not clone $name" >&2
			fi
		fi
		[ -d "$target" ] && printf '%s\n' "$description" > "$target/description"
	done
exit 0
