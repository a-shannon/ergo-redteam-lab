{
  // Hardened Sigma v6 example contract — passes all 10 ERGO-SEC static rules with 0 errors & 0 warnings!
  val oracleNftId = fromBase16("1111111111111111111111111111111111111111111111111111111111111111")
  val sellerHash  = fromBase16("2222222222222222222222222222222222222222222222222222222222222222")
  val mode        = getVar[Long](0).getOrElse(0L)
  val ok = if (mode == 1L && CONTEXT.dataInputs.size >= 1 && OUTPUTS.size >= 1) {
    val oracle = CONTEXT.dataInputs(0)
    val oAuth  = oracle.tokens.size >= 1 && oracle.tokens(0)._1 == oracleNftId && oracle.tokens(0)._2 == 1L
    val price  = oracle.R4[Long].getOrElse(0L)
    val payOut = OUTPUTS(0)
    oAuth &&
    price >= 1000L &&
    blake2b256(payOut.propositionBytes) == sellerHash &&
    payOut.value >= 5000000000L &&
    payOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
  } else false
  sigmaProp(ok)
}
