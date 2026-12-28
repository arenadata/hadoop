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

import org.apache.hadoop.classification.InterfaceAudience;
import org.apache.hadoop.conf.Configuration;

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
 */
@InterfaceAudience.Private
public class EnvironmentVariableCredentialProvider extends CredentialProvider {
  public static final String SCHEME_NAME = "env";
  private final Function<String, String> source;

  EnvironmentVariableCredentialProvider(Function<String, String> source) {
    this.source = source;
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
    if (isBlank(value)) {
      return null;
    }
    return new CredentialEntry(alias, value.toCharArray());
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
      return new EnvironmentVariableCredentialProvider(System::getenv);
    }
  }
}
