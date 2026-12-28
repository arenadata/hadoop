/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.hadoop.security.alias;

import java.io.File;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.junit.Assert.assertEquals;

/**
 * End-to-end tests for {@link EnvironmentVariableCredentialProvider} over the
 * real ServiceLoader: each test runs {@link EnvCredentialProviderSpiProbe} in
 * a child JVM whose environment is controlled, so that the variable backing
 * the {@code env:///} provider can be set, absent or blank per test. The
 * optional alias normalisation is covered by
 * {@link EnvCredentialProviderNormalizeProbe} runs of the same kind.
 */
public class TestEnvironmentVariableCredentialProviderSpi {

  private static final String VAR = "RANGER_TEST_SECRET";
  private static final String ENV = "env:///";
  private static final String DOTTED_ALIAS = "kyuubi.jdbc.password";
  private static final String NORMALIZED_VAR = "KYUUBI_JDBC_PASSWORD";
  private static final String CREDSTORE_VAR = "HADOOP_CREDSTORE_PASSWORD";

  @Rule
  public final TemporaryFolder tmp = new TemporaryFolder();

  @Test
  public void testEnvValueWinsOverClearText() throws Exception {
    assertEquals("from-env", runProbe(ENV, VAR, "clear-text", null, null, "from-env"));
  }

  @Test
  public void testMissingVariableFallsBackToClearText() throws Exception {
    assertEquals("clear-text", runProbe(ENV, VAR, "clear-text", null, null, null));
  }

  @Test
  public void testBlankVariableFallsBackToClearText() throws Exception {
    assertEquals("clear-text", runProbe(ENV, VAR, "clear-text", null, null, " \t "));
  }

  @Test
  public void testEnvWinsOverLaterProvider() throws Exception {
    assertEquals("from-env",
        runProbe(ENV + ",user:///", VAR, "", VAR, "from-user", "from-env"));
  }

  @Test
  public void testBlankEnvYieldsToLaterProvider() throws Exception {
    assertEquals("from-user",
        runProbe(ENV + ",user:///", VAR, "", VAR, "from-user", " \t "));
  }

  @Test
  public void testBareEnvSchemeEndToEnd() throws Exception {
    assertEquals("from-env", runProbe("env://", VAR, "clear-text", null, null, "from-env"));
  }

  @Test
  public void testNormalizedVariableNeedsKnobEndToEnd() throws Exception {
    assertEquals("NULL,from-env,NULL", runNormalizeProbe("env://", "from-env"));
  }

  @Test
  public void testFactoryNullConfBehavesAsDefaultEndToEnd() throws Exception {
    // the child holds only the synthetic normalised variable, so a provider
    // built with a null configuration can only resolve the dotted alias by
    // wrongly normalising it; it must behave as the default and find nothing
    assertEquals("NULL", runFactoryNullConfProbe());
  }

  @Test
  public void testJceksExactEntryBeatsNormalizedVariableWithoutKnob()
      throws Exception {
    // the store path is inside a fresh per-test folder, and the store is
    // created by the child itself, whose environment holds no
    // HADOOP_CREDSTORE_PASSWORD, so neither creation nor lookup depends on
    // the password variable of this JVM
    File storeFile = new File(tmp.newFolder(), "store.jceks");
    String storeUri = "jceks://file" + storeFile.getAbsolutePath();
    assertEquals("from-jceks,from-env,from-jceks",
        runNormalizeProbe("env://," + storeUri, "from-env",
            storeFile.getAbsolutePath()));
  }

  /**
   * Runs {@link EnvCredentialProviderNormalizeProbe} in a child JVM whose
   * environment holds only the normalised variable: {@value #NORMALIZED_VAR}
   * is set to {@code envValue}, while the dotted alias and the credstore
   * password variable are removed, so that only the normalised candidate can
   * resolve the dotted alias, and a JCEKS store named by {@code storePath},
   * if any, is created by the child itself with the default store password.
   */
  private static String runNormalizeProbe(String providerPath, String envValue)
      throws Exception {
    return runNormalizeProbe(providerPath, envValue, null);
  }

  private static String runNormalizeProbe(String providerPath, String envValue,
      String storePath) throws Exception {
    List<String> arguments = new ArrayList<>();
    arguments.add(providerPath);
    arguments.add(DOTTED_ALIAS);
    if (storePath != null) {
      arguments.add(storePath);
    }
    return runProbe(EnvCredentialProviderNormalizeProbe.class, arguments,
        Set.of(VAR, NORMALIZED_VAR, DOTTED_ALIAS, CREDSTORE_VAR),
        Map.of(NORMALIZED_VAR, envValue));
  }

  /**
   * Runs the factory mode of {@link EnvCredentialProviderNormalizeProbe} in a
   * child JVM whose environment holds only the normalised variable, set to a
   * synthetic value, while the dotted alias itself and the credstore password
   * variable are removed, so that the provider built by the factory with a
   * null configuration can only resolve the dotted alias by normalising it.
   */
  private static String runFactoryNullConfProbe() throws Exception {
    return runProbe(EnvCredentialProviderNormalizeProbe.class,
        List.of("factory-null-conf", DOTTED_ALIAS),
        Set.of(VAR, DOTTED_ALIAS, CREDSTORE_VAR),
        Map.of(NORMALIZED_VAR, "from-env"));
  }

  /**
   * Runs the probe in a child JVM and returns its trimmed stdout. The child
   * runs on the same classpath as this test but with a controlled copy of
   * the environment: {@value #VAR} is always removed and only set again when
   * {@code envValue} is not null. Fails, naming the child's stderr, when the
   * probe times out or exits with a non-zero code.
   */
  private static String runProbe(String providerPath, String name,
      String clearText, String userAlias, String userValue, String envValue)
      throws Exception {
    List<String> arguments = new ArrayList<>();
    arguments.add(providerPath);
    arguments.add(name);
    if (userAlias != null && userValue != null) {
      arguments.add(userAlias);
      arguments.add(userValue);
    }
    if (clearText != null) {
      arguments.add(clearText);
    }
    Map<String, String> envVars = new HashMap<>();
    if (envValue != null) {
      envVars.put(VAR, envValue);
    }
    return runProbe(EnvCredentialProviderSpiProbe.class, arguments,
        Set.of(VAR), envVars);
  }

  /**
   * Runs {@code probe} in a child JVM and returns its trimmed stdout. The
   * child runs on the same classpath as this test but with a controlled copy
   * of the environment: {@code removedVars} are dropped and {@code envVars}
   * are set afterwards. Fails, naming the child's stderr, when the probe
   * times out or exits with a non-zero code.
   */
  private static String runProbe(Class<?> probe, List<String> arguments,
      Set<String> removedVars, Map<String, String> envVars) throws Exception {
    return EnvCredentialProviderProbeRunner.run(probe, arguments, removedVars,
        envVars);
  }
}
