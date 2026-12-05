package org.bouncycastle.pqc.jcajce.spec;

import java.security.spec.AlgorithmParameterSpec;
import java.util.HashMap;
import java.util.Map;

import org.bouncycastle.pqc.crypto.snova.SnovaParameters;
import org.bouncycastle.util.Strings;

public class SnovaParameterSpec
    implements AlgorithmParameterSpec
{
    public static final SnovaParameterSpec SNOVA_I_K = new SnovaParameterSpec(SnovaParameters.SNOVA_I_K);
    public static final SnovaParameterSpec SNOVA_I_B = new SnovaParameterSpec(SnovaParameters.SNOVA_I_B);
    public static final SnovaParameterSpec SNOVA_I_S = new SnovaParameterSpec(SnovaParameters.SNOVA_I_S);
    public static final SnovaParameterSpec SNOVA_III_K = new SnovaParameterSpec(SnovaParameters.SNOVA_III_K);
    public static final SnovaParameterSpec SNOVA_III_B = new SnovaParameterSpec(SnovaParameters.SNOVA_III_B);
    public static final SnovaParameterSpec SNOVA_III_S = new SnovaParameterSpec(SnovaParameters.SNOVA_III_S);
    public static final SnovaParameterSpec SNOVA_V_K = new SnovaParameterSpec(SnovaParameters.SNOVA_V_K);
    public static final SnovaParameterSpec SNOVA_V_B = new SnovaParameterSpec(SnovaParameters.SNOVA_V_B);
    public static final SnovaParameterSpec SNOVA_V_S = new SnovaParameterSpec(SnovaParameters.SNOVA_V_S);

    public static final SnovaParameterSpec SNOVA_I_K_AES = new SnovaParameterSpec(SnovaParameters.SNOVA_I_K_AES);
    public static final SnovaParameterSpec SNOVA_I_B_AES = new SnovaParameterSpec(SnovaParameters.SNOVA_I_B_AES);
    public static final SnovaParameterSpec SNOVA_I_S_AES = new SnovaParameterSpec(SnovaParameters.SNOVA_I_S_AES);
    public static final SnovaParameterSpec SNOVA_III_K_AES = new SnovaParameterSpec(SnovaParameters.SNOVA_III_K_AES);
    public static final SnovaParameterSpec SNOVA_III_B_AES = new SnovaParameterSpec(SnovaParameters.SNOVA_III_B_AES);
    public static final SnovaParameterSpec SNOVA_III_S_AES = new SnovaParameterSpec(SnovaParameters.SNOVA_III_S_AES);
    public static final SnovaParameterSpec SNOVA_V_K_AES = new SnovaParameterSpec(SnovaParameters.SNOVA_V_K_AES);
    public static final SnovaParameterSpec SNOVA_V_B_AES = new SnovaParameterSpec(SnovaParameters.SNOVA_V_B_AES);
    public static final SnovaParameterSpec SNOVA_V_S_AES = new SnovaParameterSpec(SnovaParameters.SNOVA_V_S_AES);

    private static Map parameters = new HashMap();

    static
    {
        // fromName(name) looks up Strings.toLowerCase(name), but the SnovaParameters
        // names are upper-case (e.g. "SNOVA_I_K"); key by the lower-cased name so
        // fromName(getName()) round-trips. Same shape as MQOMParameterSpec.
        SnovaParameterSpec[] all = new SnovaParameterSpec[]{
            SNOVA_I_K, SNOVA_I_B, SNOVA_I_S, SNOVA_III_K, SNOVA_III_B, SNOVA_III_S, SNOVA_V_K, SNOVA_V_B, SNOVA_V_S,
            SNOVA_I_K_AES, SNOVA_I_B_AES, SNOVA_I_S_AES, SNOVA_III_K_AES, SNOVA_III_B_AES, SNOVA_III_S_AES,
            SNOVA_V_K_AES, SNOVA_V_B_AES, SNOVA_V_S_AES,
        };
        for (int i = 0; i < all.length; i++)
        {
            parameters.put(Strings.toLowerCase(all[i].name), all[i]);
        }
    }

    private final String name;

    private SnovaParameterSpec(SnovaParameters parameters)
    {
        this.name = parameters.getName();
    }

    public String getName()
    {
        return name;
    }

    public static SnovaParameterSpec fromName(String name)
    {
        return (SnovaParameterSpec)parameters.get(Strings.toLowerCase(name));
    }
}
