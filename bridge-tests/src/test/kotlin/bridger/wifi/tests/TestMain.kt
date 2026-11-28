package bridger.wifi.tests

import bridger.wifi.testkit.TestRunner
import kotlin.system.exitProcess

/** Entry point for the zero-dependency test suite. */
fun main(args: Array<String>) {
    val filter = args.firstOrNull()
    val suites = allSuites().let { all ->
        if (filter == null) all else all.filter { it.name.contains(filter, ignoreCase = true) }
    }
    val ok = TestRunner(verbose = true).run(suites)
    exitProcess(if (ok) 0 else 1)
}

fun allSuites() = listOf(
    coreJsonSuite,
    coreSignalSuite,
    coreSecuritySuite,
    coreModelSuite,
    transportCryptoSuite,
    transportChannelSuite,
    transportLinkSuite,
    transportBusSuite,
    nmcliSuite,
    iwSuite,
    iwctlSuite,
    wpaCliSuite,
    connmanSuite,
    iwconfigSuite,
    ipSuite,
    rfkillSuite,
    processRunnerSuite,
    linuxCatalogSuite,
    netshSuite,
    macosSuite,
    aircrackCsvSuite,
    airmonSuite,
    aircrackOutputSuite,
    aircrackPolicySuite,
    airodumpAdapterSuite,
    platformSuite,
    simulatorSuite,
    dispatcherSuite,
    moduleServiceSuite,
    daemonSuite
)
