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
import java.net.URI;
import java.util.Collections;
import java.util.List;
import java.util.function.Function;
import java.util.regex.Pattern;

import org.apache.hadoop.classification.InterfaceAudience;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.CommonConfigurationKeysPublic;

/**
 * A read-only CredentialProvider that resolves credentials from the
 * environment variables of the current process. The alias of a credential
 * is used as the exact name of the environment variable to look up. This
 * provider is created using a URI of "env:///"; a provider path written
 * as "env://" is treated as equivalent to "env:///".
 *
 * A variable that is not set, or whose value is null, empty or blank,
 * yields no credential entry, so that callers can fall back to the next
 * provider in the credential provider path, and then to the clear text
 * value in the configuration. Values are returned as they
 * are, with no trimming, and every call to
 * {@link #getCredentialEntry(String)} returns a fresh copy of the value.
 * The provider does not support creating, deleting or listing
 * credentials; it logs nothing, and the entries it returns hide the
 * secret in their rendering. The variable is read in the JVM that
 * performs the lookup; for a YARN container, this is the environment of
 * that container.
 *
 * When the configuration key
 * {@code hadoop.security.credential.provider.env.normalize-alias} is true,
 * an alias that yields no credential under its exact name is looked up once
 * more under a normalised name, so that aliases that follow the dotted
 * naming of configuration properties can be provisioned in the environment:
 * dots and hyphens are replaced by underscores without collapsing, ASCII
 * letters are uppercased, digits and underscores pass through unchanged, and
 * any other character leaves the alias without a candidate; the candidate
 * must match {@code [A-Z_][A-Z0-9_]*}.
 * For example, {@code kyuubi.jdbc.password} then also resolves from
 * {@code KYUUBI_JDBC_PASSWORD}. The exact name always wins: the normalised
 * name is read only when the exact variable is unset, empty or
 * whitespace-only, and an alias that normalises to itself is never read
 * twice. Aliases that differ only in the separators they use, such as
 * {@code kyuubi.jdbc.password} and {@code kyuubi_jdbc.password}, normalise
 * to the same variable and collide. The precedence is within one provider
 * call, so in a provider path such as
 * {@code env://,jceks://file/tmp/credstore.jceks} the normalised environment
 * variable wins over an exact entry of the store.
 */
@InterfaceAudience.Private
public class EnvironmentVariableCredentialProvider extends CredentialProvider {
  public static final String SCHEME_NAME = "env";

  /**
   * The shape of an environment variable name that the normalised candidate
   * must match.
   */
  private static final Pattern ENV_NAME_PATTERN =
      Pattern.compile("[A-Z_][A-Z0-9_]*");

  private final Function<String, String> source;
  private final boolean normalizeAlias;

  EnvironmentVariableCredentialProvider(Function<String, String> source) {
    this(source, false);
  }

  EnvironmentVariableCredentialProvider(Function<String, String> source,
      boolean normalizeAlias) {
    this.source = source;
    this.normalizeAlias = normalizeAlias;
  }

  @Override
  public boolean isTransient() {
    return true;
  }

  @Override
  public CredentialProvider.CredentialEntry getCredentialEntry(String alias) {
    if (alias == null || alias.isEmpty()) {
      return null;
    }
    String value = source.apply(alias);
    if (!isBlank(value)) {
      return new CredentialEntry(alias, value.toCharArray());
    }
    if (normalizeAlias) {
      String candidate = normalizeAlias(alias);
      if (candidate != null && !candidate.equals(alias)) {
        value = source.apply(candidate);
        if (!isBlank(value)) {
          return new CredentialEntry(alias, value.toCharArray());
        }
      }
    }
    return null;
  }

  @Override
  public CredentialProvider.CredentialEntry createCredentialEntry(String name,
      char[] credential) throws IOException {
    throw new IOException("Credential " + name + " cannot be created in "
        + this + ": this provider is read-only");
  }

  @Override
  public void deleteCredentialEntry(String name) throws IOException {
    throw new IOException("Credential " + name + " cannot be deleted in "
        + this + ": this provider is read-only");
  }

  @Override
  public List<String> getAliases() {
    return Collections.emptyList();
  }

  @Override
  public void flush() {
    // nothing to flush; this provider is read-only
  }

  @Override
  public String toString() {
    return SCHEME_NAME + ":///";
  }

  private static boolean isBlank(String value) {
    return value == null
        || value.codePoints().allMatch(
            cp -> Character.isWhitespace(cp) || Character.isSpaceChar(cp));
  }

  /**
   * Returns the environment variable name that {@code alias} may also be
   * looked up under, or {@code null} when it has none: dots and hyphens are
   * replaced by underscores without collapsing, ASCII letters are uppercased
   * independent of the locale, and digits and underscores pass through
   * unchanged; any other character disqualifies the alias. The result is
   * {@code null} unless it matches {@code [A-Z_][A-Z0-9_]*}, so an
   * alias that could never be a valid environment variable name has no
   * candidate at all. Aliases that differ only in the separators they use,
   * such as {@code kyuubi.jdbc.password} and {@code kyuubi_jdbc.password},
   * normalise to the same name and collide.
   */
  static String normalizeAlias(String alias) {
    if (alias == null || alias.isEmpty()) {
      return null;
    }
    StringBuilder normalized = new StringBuilder(alias.length());
    for (int i = 0; i < alias.length(); i++) {
      char c = alias.charAt(i);
      if (c >= 'a' && c <= 'z') {
        c = (char) (c - 'a' + 'A');
      } else if (c == '.' || c == '-') {
        c = '_';
      } else if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
          || c == '_')) {
        return null;
      }
      normalized.append(c);
    }
    String candidate = normalized.toString();
    return ENV_NAME_PATTERN.matcher(candidate).matches() ? candidate : null;
  }

  /**
   * A credential entry whose rendering does not reveal the secret.
   */
  private static class CredentialEntry extends CredentialProvider.CredentialEntry {
    private CredentialEntry(String alias, char[] credential) {
      super(alias, credential);
    }

    @Override
    public String toString() {
      return "alias(" + getAlias() + ")=******";
    }
  }

  public static class Factory extends CredentialProviderFactory {

    /**
     * Accept only the exact URI {@code env:///}: any authority, path,
     * query, or opaque form is rejected because a mistyped provider path
     * must fail loudly rather than silently resolve like {@code env:///}.
     * A fragment is not part of the raw scheme-specific part, so it is
     * checked separately. The error message names the accepted form
     * without echoing the given URI.
     *
     * The provider is created with the value of
     * {@code hadoop.security.credential.provider.env.normalize-alias}: when
     * true, it tries one normalised environment variable name after the
     * alias itself yields no value; see
     * {@link EnvironmentVariableCredentialProvider} for the rule and the
     * precedence. A {@code null} configuration behaves as the default: no
     * normalisation.
     */
    @Override
    public CredentialProvider createProvider(URI providerName,
                                      Configuration conf) throws IOException {
      if (!SCHEME_NAME.equals(providerName.getScheme())) {
        return null;
      }
      if (!"///".equals(providerName.getRawSchemeSpecificPart())
          || providerName.getRawFragment() != null) {
        throw new IOException("Invalid provider URI: the environment variable "
            + "credential provider accepts only the scheme " + SCHEME_NAME
            + " followed by :///");
      }
      return new EnvironmentVariableCredentialProvider(System::getenv,
          conf != null && conf.getBoolean(
              CommonConfigurationKeysPublic
                  .HADOOP_SECURITY_CREDENTIAL_PROVIDER_ENV_NORMALIZE_ALIAS,
              CommonConfigurationKeysPublic
                  .HADOOP_SECURITY_CREDENTIAL_PROVIDER_ENV_NORMALIZE_ALIAS_DEFAULT));
    }
  }
}
