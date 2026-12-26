
namespace Vector
{
    // ─── AdService ────────────────────────────────────────────────────────────
    // Free tier: renders a sponsor banner in the designated ad slot.
    // Pro tier : hides the banner entirely.
    // Swap AdProvider to any network SDK (Google AdSense WebView, etc.)
    // For beta: shows a static "Support us" CTA instead of a live ad.
    public static class AdService
    {
        public static void MountBanner(Border slot)
        {
            // Vector OSINT is 100% free & open source (GPLv3) — no ads
            slot.Visibility = System.Windows.Visibility.Collapsed;
        }

        public static void Refresh()
        {
            // Called when tier changes — UI will rebind via MountBanner
        }
    }
}
