#compdef penv
# penv completions zsh

_penv() {
    local -a commands
    commands=(
        'init:Create .env.schema from your .env and keep .env out of git'
        'run:Run a command with your secrets loaded into it'
        'push:Send your local .env to the cloud, then delete the file'
        'pull:Write a .env file from the cloud'
        'login:Sign in'
        'logout:Sign out on this machine'
        'set:Save one value (typed hidden, never shown)'
        'unset:Delete one value'
        'ls:List your keys and show which ones have a value'
        'bundle:Write an encrypted file of one environment'\''s values for a deploy'
        'encrypt:Encrypt the secrets in your .env files'
        'decrypt:Write the .env files'\'' secrets back in plain text'
        'why:Say where a key'\''s value comes from, never the value'
        'check:Find problems in .env.schema and missing values'
        'gen:Write the typed file for your language (ts, py, go, rust, php, java, csharp)'
        'scan:Find secret values committed to files'
        'guard:Write the rules that keep AI tools out of .env'
        'reveal:Show one value; an AI agent needs your approval first'
        'project:Your projects: ls, new, rename, rm'
        'env:A project'\''s environments: ls, new, rename, copy, rm'
        'machine:Identities for servers and CI'
        'app:Apps you have connected to your environments'
        'provider:The secrets providers penv reads from: ls, show, new, test, add, rm'
        'upgrade:Replace penv with the latest release'
        'completions:Print the shell completion script'
        'hook:Run as a harness hook; a payload it cannot read is refused'
        'schema:Print the schema as JSON'
        'lsp:Serve .env.schema to an editor over the Language Server Protocol on stdio'
        'help:Show help for a command'
    )
    local curcontext="$curcontext" state line
    _arguments -C \
        '--json[Emit JSON on stdout, whatever stdout is attached to]' \
        '--format[Pick the output format: json or text]:value:(json text)' \
        '--agent[Treat this session as an agent: JSON out, values masked]' \
        '--provider[Read values from this provider instead of the one @penv= names]:value:' \
        '1: :->command' \
        '*:: :->args' && return 0

    case $state in
        command) _describe -t commands 'penv command' commands ;;
        args)
            case $words[1] in
                init) _arguments '--force[Overwrite an existing .env.schema]' '--guards[Guard exactly these harnesses instead of the installed ones]:value:' '--no-guards[Write no harness rules at all]' '--output[Write the generated typed file here, relative to the repository root]:value:' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                run) _arguments '--env[The environment to read]:value:' '--no-mask[Show secrets in the command'\''s output instead of hiding them]' '--no-preload[Do not load penv'\''s masking into the command'\''s runtime (Node, Bun, Deno, Python)]' '--sealed[Give keys with @hosts to the command as placeholders; penv puts the values into requests to those hosts. Always on for an AI agent]' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' '*:command:_command_names -e' ;;
                push) _arguments '--env[The environment to write to]:value:' '--org[The organisation that owns a project penv is about to create]:value:' '--prune[Delete cloud keys the schema no longer lists]' '--to[The vendor'\''s own address to push to, where nobody can answer: <provider>:<address>/<environment>. That push deletes nothing]:value:' '--dry-run[Show what would change at the vendor, and send nothing]' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                pull) _arguments '--env[The environment to read]:value:' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                login) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                logout) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                set) _arguments '--env[The environment to write to]:value:' '--value[Refused: a value passed here lands in the shell history]:value:' '--to[The vendor'\''s own address to write to, where nobody can answer: <provider>:<address>/<environment>]:value:' '--dry-run[Show what would change at the vendor, and send nothing]' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                unset) _arguments '--env[The environment to write to]:value:' '--to[The vendor'\''s own address to write to, where nobody can answer: <provider>:<address>/<environment>]:value:' '--dry-run[Show what would change at the vendor, and send nothing]' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                ls) _arguments '--env[The environment to read]:value:' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                bundle) _arguments '--env[The environment to bundle]:value:' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                encrypt) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                decrypt) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                why) _arguments '--env[The environment to read]:value:' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                check) _arguments '--env[The environment to check]:value:' '--strict[Fail when code reads a variable .env.schema does not declare]' '--pin-hosts[Pin the hosts each computed @hosts reaches in \[hosts\], printing the ones that changed]' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                gen) _arguments '--out[Write here instead, relative to the repository root]:value:' '--check[Compare with what is on disk instead of writing]' '--options[Show what this target'\''s options change instead of writing]' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                scan) _arguments '--staged[Scan only what is staged for the next commit]' '--install-hook[Write a git pre-commit hook that runs penv scan --staged]' '--env[The environment whose values to look for]:value:' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                guard) _arguments '--all[Write every harness penv knows, installed or not]' '--check[Report coverage instead of writing]' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                reveal) _arguments '--env[The environment to read]:value:' '--approval[Print the value a person approved under this id]:value:' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                project) _penv_project ;;
                env) _penv_env ;;
                machine) _penv_machine ;;
                app) _penv_app ;;
                provider) _penv_provider ;;
                upgrade) _arguments '--check[Only report what that release is]' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                completions) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' '1: :(bash zsh fish powershell elvish)' ;;
                hook) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                schema) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                lsp) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                help) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                *) ;;
            esac ;;
    esac
}

_penv_project() {
    local -a commands
    commands=(
        'ls:List your projects and their environments'
        'new:Create a project with a development environment'
        'rename:Rename a project; a folder linked to it is updated too'
        'rm:Delete a project and every value in it, for good'
    )
    local curcontext="$curcontext" state line
    _arguments -C \
        '--json[Emit JSON on stdout, whatever stdout is attached to]' \
        '--format[Pick the output format: json or text]:value:(json text)' \
        '--agent[Treat this session as an agent: JSON out, values masked]' \
        '--provider[Read values from this provider instead of the one @penv= names]:value:' \
        '1: :->command' \
        '*:: :->args' && return 0

    case $state in
        command) _describe -t commands 'project command' commands ;;
        args)
            case $words[1] in
                ls) _arguments '--org[Only this organisation]:value:' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                new) _arguments '--org[The organisation that owns it]:value:' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                rename) _arguments '--org[]:value:' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                rm) _arguments '--org[]:value:' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                *) ;;
            esac ;;
    esac
}

_penv_env() {
    local -a commands
    commands=(
        'ls:List the project'\''s environments'
        'new:Create an empty environment'
        'rename:Rename an environment'
        'copy:Create an environment with another one'\''s keys; values are never copied'
        'rm:Delete an environment and every value in it, for good'
    )
    local curcontext="$curcontext" state line
    _arguments -C \
        '--json[Emit JSON on stdout, whatever stdout is attached to]' \
        '--format[Pick the output format: json or text]:value:(json text)' \
        '--agent[Treat this session as an agent: JSON out, values masked]' \
        '--provider[Read values from this provider instead of the one @penv= names]:value:' \
        '1: :->command' \
        '*:: :->args' && return 0

    case $state in
        command) _describe -t commands 'env command' commands ;;
        args)
            case $words[1] in
                ls) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                new) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                rename) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                copy) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                rm) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                *) ;;
            esac ;;
    esac
}

_penv_machine() {
    local -a commands
    commands=(
        'enroll:Give this server its own identity, from a one-time secret made in the console'
    )
    local curcontext="$curcontext" state line
    _arguments -C \
        '--json[Emit JSON on stdout, whatever stdout is attached to]' \
        '--format[Pick the output format: json or text]:value:(json text)' \
        '--agent[Treat this session as an agent: JSON out, values masked]' \
        '--provider[Read values from this provider instead of the one @penv= names]:value:' \
        '1: :->command' \
        '*:: :->args' && return 0

    case $state in
        command) _describe -t commands 'machine command' commands ;;
        args)
            case $words[1] in
                enroll) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                *) ;;
            esac ;;
    esac
}

_penv_app() {
    local -a commands
    commands=(
        'ls:List the apps connected to your environments'
        'revoke:Cut an app off from the keys it was given'
    )
    local curcontext="$curcontext" state line
    _arguments -C \
        '--json[Emit JSON on stdout, whatever stdout is attached to]' \
        '--format[Pick the output format: json or text]:value:(json text)' \
        '--agent[Treat this session as an agent: JSON out, values masked]' \
        '--provider[Read values from this provider instead of the one @penv= names]:value:' \
        '1: :->command' \
        '*:: :->args' && return 0

    case $state in
        command) _describe -t commands 'app command' commands ;;
        args)
            case $words[1] in
                ls) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                revoke) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                *) ;;
            esac ;;
    esac
}

_penv_provider() {
    local -a commands
    commands=(
        'ls:List the providers penv ships and the ones you added'
        'show:Show a provider'\''s @penv= line and the variables it needs, never a value'
        'new:Write the folder of a new provider for you to fill in'
        'test:Replay a provider'\''s recorded cases; nothing is sent'
        'add:Allow the program a provider is read with, or add your own provider'\''s folder'
        'rm:Take back what add allowed or added'
    )
    local curcontext="$curcontext" state line
    _arguments -C \
        '--json[Emit JSON on stdout, whatever stdout is attached to]' \
        '--format[Pick the output format: json or text]:value:(json text)' \
        '--agent[Treat this session as an agent: JSON out, values masked]' \
        '--provider[Read values from this provider instead of the one @penv= names]:value:' \
        '1: :->command' \
        '*:: :->args' && return 0

    case $state in
        command) _describe -t commands 'provider command' commands ;;
        args)
            case $words[1] in
                ls) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                show) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                new) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                test) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                add) _arguments '--program[Accept only the program with this sha256]:value:' '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                rm) _arguments '--json[Emit JSON on stdout, whatever stdout is attached to]' '--format[Pick the output format: json or text]:value:(json text)' '--agent[Treat this session as an agent: JSON out, values masked]' '--provider[Read values from this provider instead of the one @penv= names]:value:' ;;
                *) ;;
            esac ;;
    esac
}

_penv "$@"
