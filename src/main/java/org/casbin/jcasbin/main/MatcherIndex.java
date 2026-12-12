// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements. See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership. The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License. You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied. See the License for the
// specific language governing permissions and limitations
// under the License.

package org.casbin.jcasbin.main;

import org.casbin.jcasbin.model.Assertion;
import org.casbin.jcasbin.model.Model;
import org.casbin.jcasbin.rbac.DefaultRoleManager;
import org.casbin.jcasbin.rbac.DomainManager;
import org.casbin.jcasbin.rbac.RoleManager;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * MatcherIndex finds the policy rules that the matcher can match for a request, so that
 * enforce evaluates only those rules instead of every rule.
 */
final class MatcherIndex {
    // Scanning fewer rules costs less than finding the candidates.
    static final int MIN_POLICY_SIZE = 16;

    private static final int MAX_CACHED_PLANS = 1000;
    private static final int[] NO_CANDIDATES = new int[0];
    private static final String[] NO_DOMAIN = new String[0];
    private static final Pattern CALL = Pattern.compile(
        "^([A-Za-z_][A-Za-z0-9_]*)\\s*\\(\\s*([A-Za-z0-9_]+)\\s*,\\s*([A-Za-z0-9_]+)\\s*"
            + "(?:,\\s*(\"[^\"\\\\]*\"|'[^'\\\\]*'|[A-Za-z0-9_]+)\\s*)?\\)$");
    private static final Pattern EQUAL = Pattern.compile("^([A-Za-z0-9_]+)\\s*==\\s*([A-Za-z0-9_]+)$");
    private static final Set<String> EFFECTS = new HashSet<>(Arrays.asList(
        "some(where (p_eft == allow))",
        "!some(where (p_eft == deny))",
        "some(where (p_eft == allow)) && !some(where (p_eft == deny))",
        "priority(p_eft) || deny",
        "subjectPriority(p_eft) || deny"));

    private final Map<String, Plan> plans = new ConcurrentHashMap<>();
    private final Map<String, ValueIndex> valueIndexes = new ConcurrentHashMap<>();

    // A term is a top-level conjunct that is true only for rules whose policy field holds one of
    // a known set of names: g(r_x, p_y[, domain]) only for the roles linked to r_x, and
    // r_x == p_y only for r_x itself.
    private static final class Term {
        final String gName;
        final int requestIndex;
        final int policyIndex;
        final boolean hasDomain;
        final int domainRequest;
        final String domainLiteral;

        Term(String gName, int requestIndex, int policyIndex, boolean hasDomain, int domainRequest, String domainLiteral) {
            this.gName = gName;
            this.requestIndex = requestIndex;
            this.policyIndex = policyIndex;
            this.hasDomain = hasDomain;
            this.domainRequest = domainRequest;
            this.domainLiteral = domainLiteral;
        }
    }

    private static final class Plan {
        final Model model;
        final int modCount;
        final Term[] terms;

        Plan(Model model, int modCount, Term[] terms) {
            this.model = model;
            this.modCount = modCount;
            this.terms = terms;
        }
    }

    // ValueIndex maps the value of one policy field to the positions of the rules that hold it,
    // in policy order.
    private static final class ValueIndex {
        final Assertion ast;
        final List<List<String>> policy;
        final long version;
        final int size;
        final Map<String, int[]> buckets;

        ValueIndex(Assertion ast, List<List<String>> policy, long version, int size, Map<String, int[]> buckets) {
            this.ast = ast;
            this.policy = policy;
            this.version = version;
            this.size = size;
            this.buckets = buckets;
        }

        boolean isCurrent(Assertion ast) {
            return this.ast == ast && policy == ast.policy && version == ast.getPolicyVersion() && size == ast.policy.size();
        }
    }

    static boolean supportsEffect(String effect) {
        return EFFECTS.contains(effect);
    }

    /**
     * candidates returns, in policy order, the positions of the rules that the matcher can match
     * for the request, or null when every rule has to be evaluated.
     */
    int[] candidates(Model model, String expString, String rType, String pType, Object[] rvals) {
        Assertion rAst = model.model.get("r").get(rType);
        Assertion pAst = model.model.get("p").get(pType);
        if (rAst == null || pAst == null || rAst.tokens == null || rvals.length != rAst.tokens.length) {
            return null;
        }
        Plan plan = getPlan(model, expString, rType, pType);
        if (plan.terms.length == 0) {
            return null;
        }

        ValueIndex best = null;
        List<String> bestNames = null;
        int bestCount = -1;
        for (Term term : plan.terms) {
            Object value = rvals[term.requestIndex];
            if (!(value instanceof String)) {
                return null;
            }
            String name = (String) value;

            List<String> names;
            if (term.gName == null) {
                names = Collections.singletonList(name);
            } else {
                String[] domain = NO_DOMAIN;
                if (term.hasDomain) {
                    Object d = term.domainRequest >= 0 ? rvals[term.domainRequest] : term.domainLiteral;
                    if (!(d instanceof String)) {
                        return null;
                    }
                    domain = new String[]{(String) d};
                }
                names = linkedRoles(model, term.gName, name, domain);
                // Later conjuncts may throw for rules this term rejects, so stop here.
                if (names == null) {
                    break;
                }
            }

            ValueIndex idx = getValueIndex(pType, term.policyIndex, pAst);
            if (idx == null) {
                return null;
            }
            int count = 0;
            for (String n : names) {
                int[] list = idx.buckets.get(n);
                if (list != null) {
                    count += list.length;
                }
            }
            if (bestCount == -1 || count < bestCount) {
                best = idx;
                bestNames = names;
                bestCount = count;
            }
            if (bestCount == 0) {
                break;
            }
        }

        if (bestCount == -1) {
            return null;
        }
        if (bestCount == 0) {
            return NO_CANDIDATES;
        }
        int[] candidates = null;
        int filled = 0;
        for (String n : bestNames) {
            int[] list = best.buckets.get(n);
            if (list == null) {
                continue;
            }
            if (list.length == bestCount) {
                return list;
            }
            if (candidates == null) {
                candidates = new int[bestCount];
            }
            System.arraycopy(list, 0, candidates, filled, list.length);
            filled += list.length;
        }
        Arrays.sort(candidates);
        return candidates;
    }

    int planTerms(Model model, String expString, String rType, String pType) {
        return getPlan(model, expString, rType, pType).terms.length;
    }

    private static List<String> linkedRoles(Model model, String gName, String name, String[] domain) {
        Assertion gAst = model.model.get("g").get(gName);
        if (gAst == null || gAst.condRM != null || gAst.rm == null) {
            return null;
        }
        RoleManager rm = gAst.rm;
        if (rm.getClass() == DefaultRoleManager.class) {
            return ((DefaultRoleManager) rm).getLinkedRoles(name, domain);
        }
        if (rm.getClass() == DomainManager.class) {
            return ((DomainManager) rm).getLinkedRoles(name, domain);
        }
        return null;
    }

    private Plan getPlan(Model model, String expString, String rType, String pType) {
        String key = rType + " " + pType + " " + expString;
        Plan plan = plans.get(key);
        if (plan != null && plan.model == model && plan.modCount == model.getModCount()) {
            return plan;
        }
        plan = new Plan(model, model.getModCount(), analyze(model, expString, rType, pType));
        if (plans.size() >= MAX_CACHED_PLANS) {
            plans.clear();
        }
        plans.put(key, plan);
        return plan;
    }

    // analyze returns the terms among the leading conjuncts of the matcher. The full scan
    // evaluates the conjuncts in order and stops at the first false one, so a rule that a term
    // rejects never reaches a later conjunct, and only conjuncts before the first one that is
    // not a term can tell which rules are skipped without changing what is evaluated.
    private static Term[] analyze(Model model, String expString, String rType, String pType) {
        List<String> conjuncts = new ArrayList<>();
        if (!flatten(expString, conjuncts)) {
            return new Term[0];
        }
        String[] rTokens = model.model.get("r").get(rType).tokens;
        String[] pTokens = model.model.get("p").get(pType).tokens;
        Map<String, Assertion> gAssertions = model.model.containsKey("g") ? model.model.get("g") : new HashMap<>();

        List<Term> terms = new ArrayList<>();
        for (String conjunct : conjuncts) {
            Term term = parseTerm(conjunct, rTokens, pTokens, gAssertions);
            if (term == null) {
                break;
            }
            terms.add(term);
        }
        return terms.toArray(new Term[0]);
    }

    private static Term parseTerm(String conjunct, String[] rTokens, String[] pTokens, Map<String, Assertion> gAssertions) {
        Matcher m = CALL.matcher(conjunct);
        if (m.matches()) {
            int requestIndex = indexOf(rTokens, m.group(2));
            int policyIndex = indexOf(pTokens, m.group(3));
            if (!gAssertions.containsKey(m.group(1)) || requestIndex == -1 || policyIndex == -1) {
                return null;
            }
            String domain = m.group(4);
            if (domain == null) {
                return new Term(m.group(1), requestIndex, policyIndex, false, -1, null);
            }
            if (domain.charAt(0) == '"' || domain.charAt(0) == '\'') {
                return new Term(m.group(1), requestIndex, policyIndex, true, -1, domain.substring(1, domain.length() - 1));
            }
            int domainRequest = indexOf(rTokens, domain);
            return domainRequest == -1 ? null : new Term(m.group(1), requestIndex, policyIndex, true, domainRequest, null);
        }

        m = EQUAL.matcher(conjunct);
        if (m.matches()) {
            int requestIndex = indexOf(rTokens, m.group(1));
            int policyIndex = indexOf(pTokens, m.group(2));
            if (requestIndex == -1 || policyIndex == -1) {
                requestIndex = indexOf(rTokens, m.group(2));
                policyIndex = indexOf(pTokens, m.group(1));
            }
            if (requestIndex != -1 && policyIndex != -1) {
                return new Term(null, requestIndex, policyIndex, false, -1, null);
            }
        }
        return null;
    }

    private static int indexOf(String[] tokens, String token) {
        if (tokens == null) {
            return -1;
        }
        for (int i = 0; i < tokens.length; i++) {
            if (tokens[i].equals(token)) {
                return i;
            }
        }
        return -1;
    }

    // flatten appends the conjuncts of expString in evaluation order, descending into conjuncts
    // wrapped in parentheses. It returns false when the matcher is not a conjunction.
    private static boolean flatten(String expString, List<String> out) {
        List<String> conjuncts = splitTopLevelConjuncts(expString);
        if (conjuncts == null) {
            return false;
        }
        for (String conjunct : conjuncts) {
            String inner = trimOuterParentheses(conjunct);
            List<String> innerConjuncts = splitTopLevelConjuncts(inner);
            if (innerConjuncts != null && innerConjuncts.size() > 1) {
                flatten(inner, out);
            } else {
                out.add(inner);
            }
        }
        return true;
    }

    // splitTopLevelConjuncts splits expString at the && operators outside brackets and string
    // literals. It returns null when an operator with a lower precedence than && appears at the
    // top level.
    static List<String> splitTopLevelConjuncts(String expString) {
        List<String> conjuncts = new ArrayList<>();
        int depth = 0;
        int start = 0;
        for (int i = 0; i < expString.length(); i++) {
            char c = expString.charAt(i);
            switch (c) {
                case '"':
                case '\'':
                    i = stringEnd(expString, i);
                    if (i == -1) {
                        return null;
                    }
                    break;
                case '(':
                case '[':
                case '{':
                    depth++;
                    break;
                case ')':
                case ']':
                case '}':
                    if (--depth < 0) {
                        return null;
                    }
                    break;
                case '&':
                    if (depth == 0 && i + 1 < expString.length() && expString.charAt(i + 1) == '&') {
                        conjuncts.add(expString.substring(start, i).trim());
                        i++;
                        start = i + 1;
                    }
                    break;
                case '|':
                    if (depth == 0 && i + 1 < expString.length() && expString.charAt(i + 1) == '|') {
                        return null;
                    }
                    break;
                case '?':
                case ':':
                    if (depth == 0) {
                        return null;
                    }
                    break;
                default:
                    break;
            }
        }
        if (depth != 0) {
            return null;
        }
        conjuncts.add(expString.substring(start).trim());
        return conjuncts;
    }

    // trimOuterParentheses removes parentheses that enclose the whole expression.
    static String trimOuterParentheses(String s) {
        while (s.length() >= 2 && s.charAt(0) == '(' && s.charAt(s.length() - 1) == ')') {
            int depth = 0;
            for (int i = 0; i < s.length() - 1; i++) {
                char c = s.charAt(i);
                if (c == '"' || c == '\'') {
                    i = stringEnd(s, i);
                    if (i == -1) {
                        return s;
                    }
                } else if (c == '(') {
                    depth++;
                } else if (c == ')') {
                    depth--;
                }
                if (depth == 0) {
                    return s;
                }
            }
            s = s.substring(1, s.length() - 1).trim();
        }
        return s;
    }

    // stringEnd returns the position of the quote that closes the string literal starting at
    // start, or -1 if it is not closed.
    private static int stringEnd(String s, int start) {
        char quote = s.charAt(start);
        for (int i = start + 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') {
                i++;
            } else if (c == quote) {
                return i;
            }
        }
        return -1;
    }

    private ValueIndex getValueIndex(String pType, int field, Assertion ast) {
        String key = pType + " " + field;
        ValueIndex idx = valueIndexes.get(key);
        if (idx != null && idx.isCurrent(ast)) {
            return idx.buckets == null ? null : idx;
        }
        synchronized (this) {
            idx = valueIndexes.get(key);
            if (idx == null || !idx.isCurrent(ast)) {
                idx = buildValueIndex(ast, field);
                valueIndexes.put(key, idx);
            }
        }
        return idx.buckets == null ? null : idx;
    }

    // buildValueIndex leaves buckets null when a rule does not fit the policy definition, so
    // that enforce scans every rule and reports the error as before.
    private static ValueIndex buildValueIndex(Assertion ast, int field) {
        List<List<String>> policy = ast.policy;
        long version = ast.getPolicyVersion();
        int size = policy.size();
        int length = ast.tokens.length;
        Map<String, List<Integer>> lists = new HashMap<>();
        for (int i = 0; i < size; i++) {
            List<String> rule = policy.get(i);
            String value = rule.size() == length ? rule.get(field) : null;
            if (value == null) {
                return new ValueIndex(ast, policy, version, size, null);
            }
            lists.computeIfAbsent(value, k -> new ArrayList<>()).add(i);
        }
        Map<String, int[]> buckets = new HashMap<>(lists.size() * 2);
        for (Map.Entry<String, List<Integer>> entry : lists.entrySet()) {
            List<Integer> list = entry.getValue();
            int[] positions = new int[list.size()];
            for (int i = 0; i < positions.length; i++) {
                positions[i] = list.get(i);
            }
            buckets.put(entry.getKey(), positions);
        }
        return new ValueIndex(ast, policy, version, size, buckets);
    }
}
