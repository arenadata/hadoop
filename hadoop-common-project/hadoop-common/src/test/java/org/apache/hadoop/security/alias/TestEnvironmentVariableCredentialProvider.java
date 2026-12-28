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

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;

import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Tests for {@link EnvironmentVariableCredentialProvider} backed by a
 * function standing in for the process environment.
 */
public class TestEnvironmentVariableCredentialProvider {

  private static final String DOTTED = "kyuubi.jdbc.password";
  private static final String NORMALIZED = "KYUUBI_JDBC_PASSWORD";

  private static EnvironmentVariableCredentialProvider provider(
      Map<String, String> env) {
    return new EnvironmentVariableCredentialProvider(env::get);
  }

  @Test
  public void testReturnsValueForKnownAlias() {
    Map<String, String> env = new HashMap<>();
    env.put("RANGER_OPENSEARCH_PASSWORD", "s3cr3t");
    CredentialProvider.CredentialEntry entry =
        provider(env).getCredentialEntry("RANGER_OPENSEARCH_PASSWORD");
    assertNotNull(entry);
    assertEquals("RANGER_OPENSEARCH_PASSWORD", entry.getAlias());
    assertArrayEquals("s3cr3t".toCharArray(), entry.getCredential());
  }

  @Test
  public void testMissingAliasReturnsNull() throws Exception {
    Map<String, String> env = new HashMap<>();
    env.put("A", "v");
    CredentialProvider p = provider(env);
    assertNull(p.getCredentialEntry("no.such.variable"));
    assertNull(p.getCredentialEntry("a-b"));
    assertNull(p.getCredentialEntry("ключ"));
  }

  @Test
  public void testBlankValueIsAbsent() throws Exception {
    Map<String, String> env = new HashMap<>();
    env.put("EMPTY", "");
    env.put("SPACES", "   ");
    env.put("TABS", "\t\n ");
    CredentialProvider p = provider(env);
    assertNull(p.getCredentialEntry("EMPTY"));
    assertNull(p.getCredentialEntry("SPACES"));
    assertNull(p.getCredentialEntry("TABS"));
  }

  @Test
  public void testUnicodeWhitespaceValueIsAbsent() throws Exception {
    Map<String, String> env = new HashMap<>();
    env.put("NBSP", "\u00A0");
    env.put("ENS", "\u2000");
    env.put("LS", "\u2028");
    env.put("ENSPACED", " \u00A0 ");
    CredentialProvider p = provider(env);
    assertNull(p.getCredentialEntry("NBSP"));
    assertNull(p.getCredentialEntry("ENS"));
    assertNull(p.getCredentialEntry("LS"));
    assertNull(p.getCredentialEntry("ENSPACED"));
  }

  @Test
  public void testValueIsNotTrimmed() {
    Map<String, String> env = new HashMap<>();
    env.put("P", " p ");
    assertArrayEquals(" p ".toCharArray(),
        provider(env).getCredentialEntry("P").getCredential());
  }

  @Test
  public void testNullOrEmptyAliasDoesNotTouchSource() throws Exception {
    int[] calls = {0};
    CredentialProvider p = new EnvironmentVariableCredentialProvider(
        name -> { calls[0]++; return "v"; });
    assertNull(p.getCredentialEntry(null));
    assertNull(p.getCredentialEntry(""));
    assertEquals(0, calls[0]);
  }

  @Test
  public void testFreshCharArrayPerCall() throws Exception {
    Map<String, String> env = new HashMap<>();
    env.put("P", "value");
    CredentialProvider p = provider(env);
    p.getCredentialEntry("P").getCredential()[0] = 'X';
    assertArrayEquals("value".toCharArray(),
        p.getCredentialEntry("P").getCredential());
  }

  @Test
  public void testSourceFailurePropagates() {
    CredentialProvider p = new EnvironmentVariableCredentialProvider(
        name -> { throw new IllegalStateException("boom"); });
    assertThrows(IllegalStateException.class, () -> p.getCredentialEntry("P"));
  }

  @Test
  public void testEntryToStringHidesSecret() {
    Map<String, String> env = new HashMap<>();
    env.put("P", "s3cr3t");
    String rendered = provider(env).getCredentialEntry("P").toString();
    assertFalse(rendered.contains("s3cr3t"));
    assertTrue(rendered.contains("P"));
  }

  @Test
  public void testReadOnly() throws Exception {
    CredentialProvider p = provider(new HashMap<>());
    assertThrows(IOException.class,
        () -> p.createCredentialEntry("P", "v".toCharArray()));
    assertThrows(IOException.class, () -> p.deleteCredentialEntry("P"));
    assertTrue(p.getAliases().isEmpty());
    assertTrue(p.isTransient());
    assertFalse(p.needsPassword());
    p.flush();
    assertEquals("env:///", p.toString());
  }

  /**
   * A source that records the names it is asked for, in order, and answers
   * from the given map, so that the tests pin the sequence of lookups, not
   * only the results.
   */
  private static final class RecordingSource implements Function<String, String> {
    private final Map<String, String> values;
    private final List<String> requested = new ArrayList<>();

    RecordingSource(Map<String, String> values) {
      this.values = values;
    }

    @Override
    public String apply(String name) {
      requested.add(name);
      return values.get(name);
    }
  }

  private static EnvironmentVariableCredentialProvider provider(
      RecordingSource source, boolean normalizeAlias) {
    return new EnvironmentVariableCredentialProvider(source, normalizeAlias);
  }

  @Test
  public void testNormalizeDisabledByDefaultDoesNotReadCandidate() {
    RecordingSource source = new RecordingSource(Map.of(NORMALIZED, "from-env"));
    assertNull(provider(source, false).getCredentialEntry(DOTTED));
    assertEquals(List.of(DOTTED), source.requested);
    // the one-argument constructor must pin the same default
    RecordingSource oneArgSource =
        new RecordingSource(Map.of(NORMALIZED, "from-env"));
    assertNull(new EnvironmentVariableCredentialProvider(oneArgSource)
        .getCredentialEntry(DOTTED));
    assertEquals(List.of(DOTTED), oneArgSource.requested);
  }

  @Test
  public void testKnobOnReadsNormalizedVariableWhenExactMissing() {
    RecordingSource source = new RecordingSource(Map.of(NORMALIZED, "from-env"));
    CredentialProvider.CredentialEntry entry =
        provider(source, true).getCredentialEntry(DOTTED);
    assertNotNull(entry);
    assertEquals(DOTTED, entry.getAlias());
    assertArrayEquals("from-env".toCharArray(), entry.getCredential());
    assertEquals(List.of(DOTTED, NORMALIZED), source.requested);
  }

  @Test
  public void testKnobOnExactNameWins() {
    Map<String, String> env = new HashMap<>();
    env.put(DOTTED, "from-exact");
    env.put(NORMALIZED, "from-normalized");
    RecordingSource source = new RecordingSource(env);
    CredentialProvider.CredentialEntry entry =
        provider(source, true).getCredentialEntry(DOTTED);
    assertNotNull(entry);
    assertArrayEquals("from-exact".toCharArray(), entry.getCredential());
    assertEquals(List.of(DOTTED), source.requested);
  }

  @Test
  public void testKnobOnBlankExactValueFallsBackToCandidate() {
    for (String blank : new String[] {"", " \t ", "\u00A0"}) {
      Map<String, String> env = new HashMap<>();
      env.put(DOTTED, blank);
      env.put(NORMALIZED, "from-normalized");
      RecordingSource source = new RecordingSource(env);
      CredentialProvider.CredentialEntry entry =
          provider(source, true).getCredentialEntry(DOTTED);
      assertNotNull(entry);
      assertArrayEquals("blank=\"" + blank + "\"",
          "from-normalized".toCharArray(), entry.getCredential());
      assertEquals("blank=\"" + blank + "\"",
          List.of(DOTTED, NORMALIZED), source.requested);
    }
  }

  @Test
  public void testKnobOnBothBlankYieldsNullAfterTwoLookups() {
    Map<String, String> env = new HashMap<>();
    env.put(DOTTED, " ");
    env.put(NORMALIZED, "\t");
    RecordingSource source = new RecordingSource(env);
    assertNull(provider(source, true).getCredentialEntry(DOTTED));
    assertEquals(List.of(DOTTED, NORMALIZED), source.requested);
  }

  @Test
  public void testKnobOnUnnormalizableAliasIsReadOnce() {
    for (String alias : new String[] {"9db.password", "db/пароль"}) {
      RecordingSource source = new RecordingSource(new HashMap<>());
      assertNull(provider(source, true).getCredentialEntry(alias));
      assertEquals(List.of(alias), source.requested);
    }
  }

  @Test
  public void testKnobOnAlreadyNormalizedAliasIsReadOnce() {
    // the exact value is absent, so only the guard against a second read of
    // the candidate, which equals the alias here, keeps the lookup singular
    RecordingSource source = new RecordingSource(new HashMap<>());
    assertNull(provider(source, true).getCredentialEntry(NORMALIZED));
    assertEquals(List.of(NORMALIZED), source.requested);
  }

  @Test
  public void testKnobOnAlreadyNormalizedAliasExactHitIsReadOnce() {
    RecordingSource source = new RecordingSource(Map.of(NORMALIZED, "from-env"));
    CredentialProvider.CredentialEntry entry =
        provider(source, true).getCredentialEntry(NORMALIZED);
    assertNotNull(entry);
    assertArrayEquals("from-env".toCharArray(), entry.getCredential());
    assertEquals(List.of(NORMALIZED), source.requested);
  }

  @Test
  public void testAliasesDifferingOnlyInSeparatorsCollide() {
    RecordingSource source = new RecordingSource(Map.of(NORMALIZED, "shared"));
    EnvironmentVariableCredentialProvider p = provider(source, true);
    assertArrayEquals("shared".toCharArray(),
        p.getCredentialEntry("kyuubi.jdbc.password").getCredential());
    assertArrayEquals("shared".toCharArray(),
        p.getCredentialEntry("kyuubi_jdbc.password").getCredential());
  }

  @Test
  public void testNormalizeAliasRules() {
    assertEquals("KYUUBI_JDBC_PASSWORD",
        EnvironmentVariableCredentialProvider.normalizeAlias(
            "kyuubi.jdbc.password"));
    assertEquals("KYUUBI_JDBC_PASSWORD",
        EnvironmentVariableCredentialProvider.normalizeAlias(
            "kyuubi-jdbc-password"));
    assertEquals("A__B",
        EnvironmentVariableCredentialProvider.normalizeAlias("a.-b"));
    assertEquals("_DB",
        EnvironmentVariableCredentialProvider.normalizeAlias("_db"));
    assertNull(EnvironmentVariableCredentialProvider.normalizeAlias(
        "9db.password"));
    assertNull(EnvironmentVariableCredentialProvider.normalizeAlias(
        "db/password"));
    assertNull(EnvironmentVariableCredentialProvider.normalizeAlias(
        "db.пароль"));
    assertNull(EnvironmentVariableCredentialProvider.normalizeAlias(""));
  }

  @Test
  public void testNormalizeAliasIgnoresDefaultLocale() {
    Locale original = Locale.getDefault();
    try {
      Locale.setDefault(new Locale("tr", "TR"));
      assertEquals("MI_PASS",
          EnvironmentVariableCredentialProvider.normalizeAlias("mi.pass"));
      assertEquals("ID",
          EnvironmentVariableCredentialProvider.normalizeAlias("id"));
      assertEquals("KYUUBI_JDBC_PASSWORD",
          EnvironmentVariableCredentialProvider.normalizeAlias(
              "kyuubi.jdbc.password"));
    } finally {
      Locale.setDefault(original);
    }
  }

  /**
   * The knob reaches the provider through its constructor; with the knob on
   * and the exact name absent, the synthetic candidate value resolves the
   * dotted alias. No real environment is involved. The factory wiring of the
   * knob is covered end to end by
   * {@code TestEnvironmentVariableCredentialProviderSpi}.
   */
  @Test
  public void testKnobOnEnablesNormalization() {
    RecordingSource source =
        new RecordingSource(Map.of(NORMALIZED, "from-normalized"));
    CredentialProvider.CredentialEntry entry =
        provider(source, true).getCredentialEntry(DOTTED);
    assertNotNull(entry);
    assertEquals(DOTTED, entry.getAlias());
    assertArrayEquals("from-normalized".toCharArray(), entry.getCredential());
    assertEquals(List.of(DOTTED, NORMALIZED), source.requested);
  }

  /**
   * With the knob explicitly off, and with the one-argument constructor, an
   * exact synthetic entry wins and the normalised candidate is never read.
   */
  @Test
  public void testKnobOffAndOneArgConstructorKeepExactNameOnly() {
    Map<String, String> env = new HashMap<>();
    env.put(DOTTED, "from-exact");
    env.put(NORMALIZED, "from-normalized");
    CredentialProvider.CredentialEntry entry =
        provider(new RecordingSource(env), false).getCredentialEntry(DOTTED);
    assertNotNull(entry);
    assertArrayEquals("from-exact".toCharArray(), entry.getCredential());

    RecordingSource oneArgSource = new RecordingSource(env);
    entry = new EnvironmentVariableCredentialProvider(oneArgSource)
        .getCredentialEntry(DOTTED);
    assertNotNull(entry);
    assertArrayEquals("from-exact".toCharArray(), entry.getCredential());
    assertEquals(List.of(DOTTED), oneArgSource.requested);
  }
}
