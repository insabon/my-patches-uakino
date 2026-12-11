package app.template.patches.example

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.extensions.InstructionExtensions.replaceInstruction
import app.morphe.patcher.methodCall
import app.morphe.patcher.patch.ApkFileType
import app.morphe.patcher.patch.AppTarget
import app.morphe.patcher.patch.Compatibility
import app.morphe.patcher.patch.bytecodePatch
import app.morphe.patcher.string
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference

// UAKino 1.16 (ua.kino, versionCode 29). Класи обфусковані R8, імена діють лише для цієї версії.
// Патч "Ad-free tier" шукає клас за рядком, тому має пережити перейменування.

private val UAKINO_COMPATIBILITY = Compatibility(
    name = "UAKino",
    packageName = "ua.kino",
    apkFileType = ApkFileType.APK,
    appIconColor = 0xE50914,
    targets = listOf(
        AppTarget(version = "1.16")
    )
)

private fun isCall(insn: Instruction, cls: String, name: String): Boolean {
    val ref = (insn as? ReferenceInstruction)?.reference as? MethodReference ?: return false
    return ref.definingClass == cls && ref.name == name
}

// ---- QR-оверлей реклами: fd9 -> ev4.c(new rf9(url)) ----

object ShowAdQrFingerprint : Fingerprint(
    definingClass = "Luk/fd9;",
    filters = listOf(
        methodCall(definingClass = "Luk/rf9;", name = "<init>"),
        methodCall(definingClass = "Luk/ev4;", name = "c"),
    )
)

@Suppress("unused")
val removeAdsPatch = bytecodePatch(
    name = "Remove ads (1.16)",
    description = "UAKino 1.16 only. Disables the ShowAdQr ad overlay.",
    default = true
) {
    compatibleWith(UAKINO_COMPATIBILITY)

    execute {
        val method = ShowAdQrFingerprint.method
        val insns = method.implementation!!.instructions.toList()

        val initIdx = insns.indexOfFirst { isCall(it, "Luk/rf9;", "<init>") }
        check(initIdx != -1) { "rf9 constructor call not found" }

        val dispatchIdx = (initIdx + 1 until insns.size).first {
            isCall(insns[it], "Luk/ev4;", "c")
        }

        // Подія не відправляється, оверлей не зʼявляється.
        method.replaceInstruction(dispatchIdx, "nop")
    }
}

// ---- Ролик перед фільмом: wf8 повертає wba ----

object PrerollResolverFingerprint : Fingerprint(
    definingClass = "Luk/wf8;",
    filters = listOf(string("random"))
)

@Suppress("unused")
val removePrerollPatch = bytecodePatch(
    name = "Remove preroll ads (1.16)",
    description = "UAKino 1.16 only. Makes the preroll resolver return no ad, so the movie starts immediately.",
    default = true
) {
    compatibleWith(UAKINO_COMPATIBILITY)

    execute {
        val method = PrerollResolverFingerprint.method
        val insns = method.implementation!!.instructions.toList()

        // check-cast Luk/wba; одразу перед return-object (їх може бути кілька)
        val targets = insns.indices.filter { i ->
            val insn = insns[i]
            insn.opcode == Opcode.CHECK_CAST &&
                ((insn as ReferenceInstruction).reference as? TypeReference)?.type == "Luk/wba;" &&
                insns.getOrNull(i + 1)?.opcode == Opcode.RETURN_OBJECT
        }
        check(targets.isNotEmpty()) { "return (wba) not found in wf8" }

        targets.sortedDescending().forEach { i ->
            val reg = (insns[i + 1] as OneRegisterInstruction).registerA
            method.addInstructions(i + 1, "const/16 v$reg, 0x0")
        }
    }
}

// ---- Вікно оновлення: ye2.a(long) і ye2.b(long) ----

object UpdateRequiredFingerprint : Fingerprint(
    definingClass = "Luk/ye2;",
    name = "a",
    returnType = "Z",
    parameters = listOf("J"),
)

object UpdateAvailableFingerprint : Fingerprint(
    definingClass = "Luk/ye2;",
    name = "b",
    returnType = "Z",
    parameters = listOf("J"),
)

@Suppress("unused")
val disableUpdatePromptPatch = bytecodePatch(
    name = "Disable update prompt (1.16)",
    description = "UAKino 1.16 only. Hides the update dialog and the forced-update check.",
    default = true
) {
    compatibleWith(UAKINO_COMPATIBILITY)

    execute {
        UpdateRequiredFingerprint.method.addInstructions(
            0,
            """
                const/4 v0, 0x0
                return v0
            """
        )

        // b(long): є нова версія (якщо такого методу немає, просто пропускаємо)
        runCatching { UpdateAvailableFingerprint.method }.getOrNull()?.addInstructions(
            0,
            """
                const/4 v0, 0x0
                return v0
            """
        )
    }
}

// ---- Експеримент: тариф без реклами (adFree = true), клас шукаємо за рядком ----
// У 1.16 це uk.oe: AdsTier(group: Integer, adFree: boolean). Перед кожним return-void
// конструктора виставляємо поле adFree = true. Для перевірки: вмикайте окремо від інших патчів реклами.

object AdsTierToStringFingerprint : Fingerprint(
    name = "toString",
    returnType = "Ljava/lang/String;",
    filters = listOf(string("AdsTier(group=")),
)

// Номер регістра останнього параметра, який не займає два регістри (long/double). p0 = this.
private fun scratchParamRegister(paramTypes: List<String>): Int? {
    var reg = 1
    var last: Int? = null
    for (type in paramTypes) {
        val wide = type == "J" || type == "D"
        if (!wide) last = reg
        reg += if (wide) 2 else 1
    }
    return last
}

@Suppress("unused")
val adFreeTierPatch = bytecodePatch(
    name = "Ad-free tier (1.16)",
    description = "UAKino 1.16 only. Experimental: forces AdsTier.adFree = true (class found by string).",
    default = false
) {
    compatibleWith(UAKINO_COMPATIBILITY)

    execute {
        val tierClass = AdsTierToStringFingerprint.classDef

        val booleanFields = tierClass.fields.filter { it.type == "Z" }
        check(booleanFields.size == 1) { "AdsTier: expected one boolean field, found ${booleanFields.size}" }
        val adFreeField = booleanFields.single()

        val constructors = tierClass.methods.filter { it.name == "<init>" }
        check(constructors.isNotEmpty()) { "AdsTier: no constructors found" }

        constructors.forEach { constructor ->
            val insns = constructor.implementation!!.instructions.toList()
            val scratch = scratchParamRegister(constructor.parameterTypes.map { it.toString() })
            check(scratch != null) { "AdsTier: no free parameter register" }

            val returns = insns.indices.filter { insns[it].opcode == Opcode.RETURN_VOID }
            check(returns.isNotEmpty()) { "AdsTier: constructor has no return-void" }

            returns.sortedDescending().forEach { index ->
                constructor.addInstructions(
                    index,
                    """
                        const/16 p$scratch, 0x1
                        iput-boolean p$scratch, p0, ${tierClass.type}->${adFreeField.name}:Z
                    """
                )
            }
        }
    }
}
