ThisBuild / scalaVersion := "2.13.16"
ThisBuild / organization := "io.github.a-shannon"
ThisBuild / version      := "0.5.0"

lazy val root = (project in file("."))
  .settings(
    name := "ergo-redteam-lab",
    libraryDependencies ++= Seq(
      "org.scorexfoundation" %% "sigma-state" % "6.0.3",
      "org.scalatest"        %% "scalatest"   % "3.2.20" % Test
    ),
    scalacOptions ++= Seq("-deprecation", "-feature", "-unchecked"),
    Test / parallelExecution := false,
    Test / fork              := false,
    Compile / mainClass      := Some("ergo.redteam.RedTeamLabApp"),
    assembly / mainClass     := Some("ergo.redteam.RedTeamLabApp"),
    assembly / assemblyJarName := s"ergo-redteam-lab-${version.value}.jar",
    assembly / assemblyMergeStrategy := {
      case PathList("META-INF", "MANIFEST.MF") => MergeStrategy.discard
      case PathList("META-INF", xs @ _*) if xs.lastOption.exists(f => f.endsWith(".SF") || f.endsWith(".DSA") || f.endsWith(".RSA")) => MergeStrategy.discard
      case PathList("META-INF", "services", _*) => MergeStrategy.concat
      case "reference.conf" | "application.conf" => MergeStrategy.concat
      case "module-info.class" => MergeStrategy.discard
      case PathList("META-INF", "versions", _*) => MergeStrategy.first
      case _ => MergeStrategy.first
    }
  )
