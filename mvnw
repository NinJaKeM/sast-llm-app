#!/bin/sh
# ----------------------------------------------------------------------------
# Apache Maven Wrapper startup script (simplified), version 3.3.2
# ----------------------------------------------------------------------------

# Find project base dir (directory containing .mvn)
find_basedir() {
  wdir=$(pwd)
  while [ -n "$wdir" ]; do
    if [ -d "$wdir/.mvn" ]; then
      basedir=$wdir
      break
    fi
    parent=$(dirname "$wdir")
    [ "$parent" = "$wdir" ] && break
    wdir=$parent
  done
  echo "${basedir:-$(pwd)}"
}

MAVEN_PROJECTBASEDIR=$(find_basedir)

if [ -n "$JAVA_HOME" ]; then
  JAVACMD="$JAVA_HOME/bin/java"
else
  JAVACMD=$(command -v java)
fi

if [ ! -x "$JAVACMD" ] && [ ! -f "$JAVACMD" ]; then
  echo "Error: JAVA_HOME is not set and no 'java' found in PATH." >&2
  exit 1
fi

WRAPPER_JAR="$MAVEN_PROJECTBASEDIR/.mvn/wrapper/maven-wrapper.jar"
WRAPPER_LAUNCHER=org.apache.maven.wrapper.MavenWrapperMain

exec "$JAVACMD" \
  $MAVEN_OPTS \
  $MAVEN_DEBUG_OPTS \
  -classpath "$WRAPPER_JAR" \
  "-Dmaven.multiModuleProjectDirectory=$MAVEN_PROJECTBASEDIR" \
  $WRAPPER_LAUNCHER $MAVEN_CONFIG "$@"
