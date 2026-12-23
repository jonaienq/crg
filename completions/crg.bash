# bash completion for crg

_crg_complete() {
    local cur prev opts
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    opts="-e --regexp -f --file -F --fixed-strings -i --ignore-case -s --case-sensitive \
          -S --smart-case -w --word-regexp -x --line-regexp -v --invert-match \
          -U --multiline --multiline-dotall -P --pcre2 --no-unicode --no-pcre2-unicode \
          -. --hidden --no-hidden --no-ignore --no-ignore-vcs --no-ignore-dot \
          --no-ignore-global --no-ignore-exclude --no-ignore-parent --no-ignore-files \
          --no-require-git --ignore-file --ignore-file-case-insensitive -u --unrestricted \
          -L --follow -d --max-depth --max-filesize --one-file-system -g --glob --iglob \
          --glob-case-insensitive -t --type -T --type-not --type-add --type-clear --type-list \
          -a --text --binary --mmap --no-mmap -j --threads -n --line-number -N --no-line-number \
          -H --with-filename -I --no-filename --heading --no-heading --column --no-column \
          -b --byte-offset -c --count --count-matches --include-zero -l --files-with-matches \
          --files-without-match --files -o --only-matching -r --replace -A --after-context \
          -B --before-context -C --context --context-separator --no-context-separator \
          --field-match-separator --field-context-separator -M --max-columns --max-columns-preview \
          -m --max-count -q --quiet -p --pretty -0 --null --null-data --crlf --vimgrep --json \
          --stats --passthru --trim --stop-on-nonmatch --sort --sortr --sort-files \
          --path-separator --color --no-messages -h --help -V --version"

    case "${prev}" in
        --color)
            COMPREPLY=( $(compgen -W "auto always ansi never" -- "${cur}") )
            return 0
            ;;
        --sort|--sortr)
            COMPREPLY=( $(compgen -W "none path modified accessed created" -- "${cur}") )
            return 0
            ;;
        -f|--file|--ignore-file)
            COMPREPLY=( $(compgen -f -- "${cur}") )
            return 0
            ;;
        -e|--regexp|-g|--glob|--iglob|-t|--type|-T|--type-not|--type-add|--type-clear|\
        -r|--replace|-A|--after-context|-B|--before-context|-C|--context|-m|--max-count|\
        -M|--max-columns|-j|--threads|-d|--max-depth|--max-filesize|--path-separator|\
        --context-separator|--field-match-separator|--field-context-separator)
            return 0
            ;;
    esac

    if [[ "${cur}" == -* ]]; then
        COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
        return 0
    fi

    COMPREPLY=( $(compgen -f -- "${cur}") )
}

complete -F _crg_complete crg
