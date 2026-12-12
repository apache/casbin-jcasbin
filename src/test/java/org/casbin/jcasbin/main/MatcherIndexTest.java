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

import org.casbin.jcasbin.model.Model;
import org.casbin.jcasbin.util.BuiltInFunctions;
import org.casbin.jcasbin.util.Util;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Random;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.fail;

public class MatcherIndexTest {
    private static final String REQUEST = "[request_definition]\n"
        + "r = sub, obj, act\n"
        + "[policy_definition]\n"
        + "p = sub, obj, act, eft\n"
        + "[role_definition]\n"
        + "g = _, _\n"
        + "g2 = _, _\n";

    private static final String DOMAIN_REQUEST = "[request_definition]\n"
        + "r = sub, dom, obj, act\n"
        + "[policy_definition]\n"
        + "p = sub, dom, obj, act, eft\n"
        + "[role_definition]\n"
        + "g = _, _, _\n";

    private static final String ALLOW = "[policy_effect]\ne = some(where (p.eft == allow))\n";
    private static final String ALLOW_AND_DENY = "[policy_effect]\ne = some(where (p.eft == allow)) && !some(where (p.eft == deny))\n";

    private boolean enableLog;

    private static final class Case {
        final String name;
        final String model;
        final boolean domains;
        final boolean pattern;
        final boolean invalidRegex;
        final int terms;

        Case(String name, String model, boolean domains, boolean pattern, boolean invalidRegex, int terms) {
            this.name = name;
            this.model = model;
            this.domains = domains;
            this.pattern = pattern;
            this.invalidRegex = invalidRegex;
            this.terms = terms;
        }
    }

    private static final class Outcome {
        final Boolean allow;
        final List<String> explain;
        final String error;

        Outcome(Boolean allow, List<String> explain, String error) {
            this.allow = allow;
            this.explain = explain;
            this.error = error;
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof Outcome)) {
                return false;
            }
            Outcome other = (Outcome) o;
            return Objects.equals(allow, other.allow) && Objects.equals(explain, other.explain) && Objects.equals(error, other.error);
        }

        @Override
        public int hashCode() {
            return Objects.hash(allow, explain, error);
        }

        @Override
        public String toString() {
            return error != null ? error : allow + " " + explain;
        }
    }

    @BeforeClass
    public void disableLog() {
        enableLog = Util.enableLog;
        Util.enableLog = false;
    }

    @AfterClass
    public void restoreLog() {
        Util.enableLog = enableLog;
    }

    private static List<Case> cases() {
        String rbac = "[matchers]\nm = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act\n";
        String domains = DOMAIN_REQUEST + ALLOW_AND_DENY
            + "[matchers]\nm = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.obj == p.obj && r.act == p.act\n";
        return Arrays.asList(
            new Case("rbac", REQUEST + ALLOW + rbac, false, false, false, 3),
            new Case("deny", REQUEST + ALLOW_AND_DENY + rbac, false, false, false, 3),
            new Case("deny-override", REQUEST + "[policy_effect]\ne = !some(where (p.eft == deny))\n" + rbac, false, false, false, 3),
            new Case("priority", REQUEST + "[policy_effect]\ne = priority(p.eft) || deny\n" + rbac, false, false, false, 3),
            new Case("subject-priority", REQUEST + "[policy_effect]\ne = subjectPriority(p.eft) || deny\n" + rbac, false, false, false, 3),
            new Case("resource-roles", REQUEST + ALLOW_AND_DENY
                + "[matchers]\nm = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act\n", false, false, false, 3),
            new Case("keymatch", REQUEST + ALLOW
                + "[matchers]\nm = (g(r.sub, p.sub) && keyMatch(r.obj, p.obj)) && regexMatch(r.act, p.act)\n", false, false, false, 1),
            new Case("equality", REQUEST + ALLOW_AND_DENY
                + "[matchers]\nm = p.sub == r.sub && r.obj == p.obj && r.act == p.act\n", false, false, false, 3),
            new Case("disjunction", REQUEST + ALLOW
                + "[matchers]\nm = g(r.sub, p.sub) && r.obj == p.obj || r.sub == \"u1\"\n", false, false, false, 0),
            new Case("leading-function", REQUEST + ALLOW
                + "[matchers]\nm = keyMatch(r.obj, p.obj) && g(r.sub, p.sub) && r.act == p.act\n", false, false, false, 0),
            new Case("pattern", REQUEST + ALLOW
                + "[matchers]\nm = g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && r.act == p.act\n", false, true, false, 1),
            new Case("invalid-regex", REQUEST + ALLOW_AND_DENY
                + "[matchers]\nm = g(r.sub, p.sub) && regexMatch(r.act, p.act) && r.obj == p.obj\n", false, false, true, 1),
            new Case("domains", domains, true, false, false, 4),
            new Case("domain-literal", DOMAIN_REQUEST + ALLOW_AND_DENY
                + "[matchers]\nm = g(r.sub, p.sub, \"d1\") && r.dom == p.dom && r.obj == p.obj && r.act == p.act\n", true, false, false, 4));
    }

    @Test
    public void testMatchesFullScan() {
        for (Case c : cases()) {
            for (long seed = 0; seed < 5; seed++) {
                testSeed(c, seed);
            }
        }
    }

    private static Outcome enforce(CoreEnforcer e, Object... request) {
        try {
            EnforceResult result = e.enforceEx(request);
            return new Outcome(result.isAllow(), result.getExplain(), null);
        } catch (RuntimeException ex) {
            return new Outcome(null, null, ex.getClass().getName() + ": " + ex.getMessage());
        }
    }

    private static void testSeed(Case c, long seed) {
        Model m = new Model();
        m.loadModelFromText(c.model);
        Enforcer e = new Enforcer(m);
        if (c.pattern) {
            e.addNamedMatchingFunc("g", "KeyMatch", BuiltInFunctions::keyMatch);
        }

        Random rnd = new Random(seed);
        Generator gen = new Generator(rnd, c);
        List<List<String>> rules = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            rules.add(gen.rule());
        }
        e.addPolicies(rules);

        List<List<String>> links = new ArrayList<>();
        for (int i = 0; i < 120; i++) {
            List<String> link = new ArrayList<>(Arrays.asList(gen.subject(), gen.pick("r", 20)));
            if (c.domains) {
                link.add(gen.pick("d", 3));
            }
            links.add(link);
        }
        e.addGroupingPolicies(links);
        if (!c.domains) {
            List<List<String>> objLinks = new ArrayList<>();
            for (int i = 0; i < 20; i++) {
                objLinks.add(Arrays.asList(gen.pick("o", 10), gen.pick("o", 10)));
            }
            e.addNamedGroupingPolicies("g2", objLinks);
        }

        String exp = m.model.get("m").get("m").value;
        assertEquals(e.matcherIndex.planTerms(m, exp, "r", "p"), c.terms, c.name);

        int indexed = 0;
        for (int i = 0; i < 200; i++) {
            Object[] request = gen.request();
            e.matcherIndexDisabled = true;
            Outcome want = enforce(e, request);
            e.matcherIndexDisabled = false;
            Outcome got = enforce(e, request);
            assertEquals(got, want, c.name + " seed " + seed + " request " + Arrays.toString(request));
            if (e.matcherIndex.candidates(m, exp, "r", "p", request) != null) {
                indexed++;
            }

            switch (rnd.nextInt(30)) {
                case 0:
                    e.removeGroupingPolicy(links.get(rnd.nextInt(links.size())));
                    break;
                case 1:
                    e.removePolicy(rules.get(rnd.nextInt(rules.size())));
                    break;
                case 2:
                    e.updatePolicy(rules.get(rnd.nextInt(rules.size())), gen.rule());
                    break;
                case 3:
                    e.addPolicy(gen.rule());
                    break;
                case 4:
                    e.removeFilteredPolicy(0, gen.subject());
                    break;
                default:
                    break;
            }
        }

        if (c.terms > 0 && !c.pattern) {
            assertTrue(indexed > 0, c.name + " was never indexed");
        }
        if (c.pattern) {
            assertEquals(indexed, 0, c.name);
        }
    }

    private static final class Generator {
        final Random rnd;
        final Case c;
        final String[] acts;
        final String[] effects = {"allow", "allow", "allow", "deny", "unknown"};

        Generator(Random rnd, Case c) {
            this.rnd = rnd;
            this.c = c;
            this.acts = c.invalidRegex ? new String[]{"read", "write", "read|write", "("} : new String[]{"read", "write", "read|write"};
        }

        String pick(String prefix, int n) {
            return prefix + rnd.nextInt(n);
        }

        String subject() {
            if (c.pattern && rnd.nextInt(5) == 0) {
                return "r*";
            }
            return rnd.nextInt(2) == 0 ? pick("u", 30) : pick("r", 20);
        }

        List<String> rule() {
            String act = acts[rnd.nextInt(acts.length)];
            if (c.invalidRegex && act.equals("(") && rnd.nextInt(12) != 0) {
                act = "read";
            }
            String effect = effects[rnd.nextInt(effects.length)];
            if (c.domains) {
                return Arrays.asList(subject(), pick("d", 3), pick("o", 10), acts[rnd.nextInt(2)], effect);
            }
            String obj = rnd.nextInt(4) == 0 ? "/" + pick("o", 10) + "/*" : pick("o", 10);
            return Arrays.asList(subject(), obj, act, effect);
        }

        Object[] request() {
            String obj = rnd.nextInt(3) == 0 ? "/" + pick("o", 10) + "/x" : pick("o", 10);
            Object[] request = c.domains
                ? new Object[]{subject(), pick("d", 3), obj, acts[rnd.nextInt(2)]}
                : new Object[]{subject(), obj, acts[rnd.nextInt(2)]};
            if (rnd.nextInt(10) == 0) {
                request[0] = "nobody";
            }
            return request;
        }
    }

    @Test
    public void testFallbacks() {
        Model m = new Model();
        m.loadModelFromText(REQUEST + ALLOW + "[matchers]\nm = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act\n");
        Enforcer e = new Enforcer(m);
        for (int i = 0; i < 20; i++) {
            e.addPolicy("r" + i, "o" + i, "read", "allow");
        }
        e.addGroupingPolicy("alice", "r3");
        String exp = m.model.get("m").get("m").value;

        assertEquals(e.matcherIndex.candidates(m, exp, "r", "p", new Object[]{"alice", "o3", "read"}).length, 1);
        assertTrue(e.enforce("alice", "o3", "read"));
        assertNull(e.matcherIndex.candidates(m, exp, "r", "p", new Object[]{1, "o3", "read"}));
        assertNull(e.matcherIndex.candidates(m, exp, "r", "p", new Object[]{"alice", "o3"}));

        m.model.get("p").get("p").policy.add(Arrays.asList("alice", "o3"));
        assertNull(e.matcherIndex.candidates(m, exp, "r", "p", new Object[]{"alice", "o3", "read"}));
        try {
            e.enforce("bob", "o3", "read");
            fail("expected the full scan to report the malformed rule");
        } catch (RuntimeException ex) {
            assertTrue(ex.getMessage().contains("invalid policy size"), ex.getMessage());
        }
        m.model.get("p").get("p").policy.remove(m.model.get("p").get("p").policy.size() - 1);

        e.setRoleManager(new org.casbin.jcasbin.rbac.GroupRoleManager(10));
        e.buildRoleLinks();
        assertNull(e.matcherIndex.candidates(m, exp, "r", "p", new Object[]{"alice", "o3", "read"}));
        assertTrue(e.enforce("alice", "o3", "read"));
    }

    @Test
    public void testPolicyChanges() {
        Model m = new Model();
        m.loadModelFromText(REQUEST + ALLOW + "[matchers]\nm = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act\n");
        Enforcer e = new Enforcer(m);
        for (int i = 0; i < 20; i++) {
            e.addPolicy("r" + i, "o" + i, "read", "allow");
        }
        assertTrue(e.enforce("r3", "o3", "read"));
        assertTrue(!e.enforce("alice", "o3", "read"));

        e.updatePolicy(Arrays.asList("r3", "o3", "read", "allow"), Arrays.asList("alice", "o3", "read", "allow"));
        assertTrue(e.enforce("alice", "o3", "read"));
        assertTrue(!e.enforce("r3", "o3", "read"));

        e.addGroupingPolicy("bob", "r4");
        assertTrue(e.enforce("bob", "o4", "read"));
        e.removeGroupingPolicy("bob", "r4");
        assertTrue(!e.enforce("bob", "o4", "read"));

        e.removeFilteredPolicy(0, "alice");
        assertTrue(!e.enforce("alice", "o3", "read"));
        e.addPolicy("alice", "o5", "read", "allow");
        assertTrue(e.enforce("alice", "o5", "read"));

        e.clearPolicy();
        for (int i = 0; i < 20; i++) {
            e.addPolicy("u" + i, "o" + i, "read", "allow");
        }
        assertTrue(!e.enforce("alice", "o5", "read"));
        assertTrue(e.enforce("u5", "o5", "read"));
    }

    @Test
    public void testConcurrentEnforce() throws Exception {
        Model m = new Model();
        m.loadModelFromText(REQUEST + ALLOW_AND_DENY + "[matchers]\nm = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act\n");
        SyncedEnforcer e = new SyncedEnforcer(m);
        Random rnd = new Random(42);
        Generator gen = new Generator(rnd, new Case("concurrent", "", false, false, false, 3));
        for (int i = 0; i < 300; i++) {
            e.addPolicy(gen.rule());
        }
        for (int i = 0; i < 120; i++) {
            e.addGroupingPolicy(gen.subject(), gen.pick("r", 20));
        }
        for (int i = 0; i < 20; i++) {
            e.addNamedGroupingPolicy("g2", gen.pick("o", 10), gen.pick("o", 10));
        }

        List<Object[]> requests = new ArrayList<>();
        List<Outcome> wants = new ArrayList<>();
        e.matcherIndexDisabled = true;
        for (int i = 0; i < 500; i++) {
            Object[] request = gen.request();
            requests.add(request);
            wants.add(enforce(e, request));
        }
        e.matcherIndexDisabled = false;

        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < 4; t++) {
                futures.add(pool.submit(() -> {
                    for (int i = 0; i < requests.size(); i++) {
                        assertEquals(enforce(e, requests.get(i)), wants.get(i));
                    }
                }));
            }
            for (Future<?> future : futures) {
                future.get();
            }
        } finally {
            pool.shutdown();
        }
    }

    @Test
    public void testSplitTopLevelConjuncts() {
        assertEquals(MatcherIndex.splitTopLevelConjuncts("g(r_sub, p_sub) && r_obj == p_obj"),
            Arrays.asList("g(r_sub, p_sub)", "r_obj == p_obj"));
        assertEquals(MatcherIndex.splitTopLevelConjuncts("(a && b) && keyMatch(r_obj, \"x&&y\")"),
            Arrays.asList("(a && b)", "keyMatch(r_obj, \"x&&y\")"));
        assertNull(MatcherIndex.splitTopLevelConjuncts("a && b || c"));
        assertNull(MatcherIndex.splitTopLevelConjuncts("a ? b : c"));
        assertNull(MatcherIndex.splitTopLevelConjuncts("a ?? b"));
        assertEquals(MatcherIndex.splitTopLevelConjuncts("a && 'x||y'"), Arrays.asList("a", "'x||y'"));
        assertEquals(MatcherIndex.trimOuterParentheses("((a && b))"), "a && b");
        assertEquals(MatcherIndex.trimOuterParentheses("(a) && (b)"), "(a) && (b)");
        assertEquals(MatcherIndex.trimOuterParentheses("(\")\" == a)"), "\")\" == a");
    }
}
