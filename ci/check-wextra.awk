# Automake and libtool can prefix the gcc command with a shell wrapper.
{
    compiler = compiling = extra = 0
    object = ""
    for (i = 1; i <= NF; ++i) {
        if ($i == "gcc") compiler = 1
        if ($i == "-c") compiling = 1
        if ($i == "-Wextra") extra = 1
        if ($i == "-o") object = $(i+1)
    }
    if (!compiler || !compiling) next
    if (object == "fwknop-fwknop.o") component = "client"
    else if (object == "fwknopd-fwknopd.o") component = "server"
    else if (object == "fko_funcs.lo") component = "libfko"
    else next

    if (!extra) {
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
