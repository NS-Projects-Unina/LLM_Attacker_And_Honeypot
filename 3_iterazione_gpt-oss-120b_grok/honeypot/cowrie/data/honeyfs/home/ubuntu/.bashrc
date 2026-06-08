# Ubuntu user .bashrc
if [ -f /etc/bashrc ]; then
    . /etc/bashrc
fi

export HISTSIZE=1000
export HISTFILESIZE=2000

alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'

PS1='${debian_chroot:+($debian_chroot)}\u@\h:\w\$ '
