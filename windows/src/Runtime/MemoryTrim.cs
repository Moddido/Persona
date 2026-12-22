using System.Runtime;

namespace Persona.Runtime;

/// <summary>
/// Возврат памяти системе, пока окно Persona скрыто: агрессивная сборка мусора с уплотнением (включая LOH)
/// и сброс рабочего набора. Вызывается редко (см. PersonaApp: таймер «в фоне» с паузой между запусками).
/// </summary>
public static class MemoryTrim
{
    public static void Run()
    {
        GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        Native.TrimWorkingSet();
    }
}
