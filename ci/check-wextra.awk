# Check real compilation commands for the package's three main components.
# Automake may print a shell expression before the final source basename.
/(^|[[:space:]])gcc[[:space:]]/ && / -c / {
    if ($0 ~ / -o fwknop-fwknop\.o /) component = "client"
    else if ($0 ~ / -o fwknopd-fwknopd\.o /) component = "server"
    else if ($0 ~ / -o fko_funcs\.lo /) component = "libfko"
    else next

    if ($0 !~ / -Wextra([[:space:]]|$)/) {
        print "Missing -Wextra: " $0 > "/dev/stderr"
        bad = 1
    }
    seen[component] = 1
}
END {
    if (!seen["client"] || !seen["server"] || !seen["libfko"]) {
        print "Missing compile command for client, server or libfko" > "/dev/stderr"
        bad = 1
    }
    exit (bad ? 1 : 0)
}
