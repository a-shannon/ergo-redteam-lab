{
  // Intentionally vulnerable example contract for `ergo-redteam-lab audit-file` demonstration:
  //   1. Unguarded getVar[Long](0).get (ERGO-SEC-001 hoisting crash!)
  //   2. Unauthenticated CONTEXT.dataInputs(0) read (ERGO-SEC-002 spoofed oracle!)
  //   3. Payout without SELF.id binding (ERGO-SEC-003 double-satisfaction!)
  val mode   = getVar[Long](0).get
  val oracle = CONTEXT.dataInputs(0)
  val price  = oracle.R4[Long].get
  sigmaProp(mode == 1L && price >= 1000L && OUTPUTS(0).value >= 5000000000L)
}
