# Greeting that fits the window: art + system info when wide, art alone (smaller as needed) when not.
function fish_greeting
    set -l dir ~/.config/fastfetch
    # 130 columns = the art plus the longest info line
    if test $COLUMNS -ge 130
        fastfetch
        return
    end
    set -l art
    if test $COLUMNS -ge 52 -a $LINES -ge 20
        set art $dir/blackhole.txt
    else if test $COLUMNS -ge 42 -a $LINES -ge 17
        set art $dir/blackhole-small.txt
    else if test $COLUMNS -ge 22
        set art $dir/blackhole-tiny.txt
    else
        return
    end
    fastfetch --logo-type file --logo $art --structure break
end

# Redraw on window resize, but only until the first command, so real output is never cleared.
function __greeting_resize --on-signal WINCH
    set -q __greeting_done; and return
    printf '\e[H\e[2J'
    fish_greeting
    commandline -f repaint
end

function __greeting_done --on-event fish_preexec
    set -g __greeting_done 1
end
