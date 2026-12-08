_proxybridge_sync() {
    local previous=$? state="$HOME/.config/proxybridge/active"
    local marker address inode url extra name flags
    local -a names=(http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY)
    if [[ -f $state && ! -L $state ]] &&
       IFS=' ' read -r marker address inode url extra < "$state" &&
       [[ -z $extra && $marker =~ ^[a-zA-Z0-9_]+$ && $address =~ ^0100007F:[0-9A-F]{4}$ && $inode =~ ^[0-9]+$ ]] &&
       [[ $url =~ ^http://[A-Za-z0-9_]+:[A-Za-z0-9_]+@127\.0\.0\.1:([0-9]{1,5})$ ]] &&
       (( 10#${BASH_REMATCH[1]} == 16#${address:9} )) &&
       awk -v addr="$address" -v ino="$inode" '$2 == addr && $4 == "0A" && $10 == ino {found=1; exit} END {exit !found}' /proc/net/tcp 2>/dev/null; then
        if [[ ${_PB_URL-} != "$url" ]]; then
            if [[ -z ${_PB_URL-} ]]; then
                declare -gA _PB_VALUE=() _PB_EXPORT=()
                for name in "${names[@]}"; do
                    [[ -v $name ]] || continue
                    if [[ -n ${PROXYBRIDGE_INHERITED-} && ${PROXYBRIDGE_INHERITED} == "${!name}" ]]; then continue; fi
                    _PB_VALUE[$name]=${!name}
                    flags=$(declare -p "$name")
                    flags=${flags#declare -}
                    [[ ${flags%% *} != *x* ]] || _PB_EXPORT[$name]=1
                done
            fi
            for name in "${names[@]}"; do export "$name=$url"; done
            _PB_URL=$url
            export PROXYBRIDGE_INHERITED="$url"
        fi
    elif [[ -n ${_PB_URL:-${PROXYBRIDGE_INHERITED-}} ]]; then
        for name in "${names[@]}"; do
            [[ ${!name-} == "${_PB_URL:-${PROXYBRIDGE_INHERITED-}}" ]] || continue
            unset "$name"
            if [[ -n ${_PB_URL-} && ${_PB_VALUE[$name]+present} ]]; then
                printf -v "$name" '%s' "${_PB_VALUE[$name]}"
                [[ ${_PB_EXPORT[$name]-} != 1 ]] || export "$name"
            fi
        done
        unset _PB_URL _PB_VALUE _PB_EXPORT PROXYBRIDGE_INHERITED
    fi
    return "$previous"
}

_proxybridge_hook() {
    local decl entry
    [[ $- == *i* ]] || return 0
    decl=$(declare -p PROMPT_COMMAND 2>/dev/null) || decl=''
    decl=${decl#declare -}
    [[ ${decl%% *} != *r* ]] || return 0
    if [[ ${decl%% *} == *a* ]]; then
        for entry in "${PROMPT_COMMAND[@]}"; do [[ $entry != _proxybridge_sync ]] || return 0; done
        PROMPT_COMMAND+=(_proxybridge_sync)
    elif [[ ${PROMPT_COMMAND-} != *'_proxybridge_sync'* ]]; then
        PROMPT_COMMAND="${PROMPT_COMMAND:+$PROMPT_COMMAND$'\n'}_proxybridge_sync"
    fi
}

_proxybridge_hook
_proxybridge_sync || :
