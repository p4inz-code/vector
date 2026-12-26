namespace Vector
{
    /// <summary>
    /// Lightweight shared state for passing data between pages without coupling.
    /// </summary>
    public static class ScanState
    {
        public static string? PendingTarget { get; set; }
    }
}
