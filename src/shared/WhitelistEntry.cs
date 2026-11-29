namespace CapabilityDenialSystem
{
    public class WhitelistEntry
    {
        public string name { get; set; }
        public string path { get; set; }
        public string sha256 { get; set; }
        public bool allow_screen_capture { get; set; }
        public bool allow_keyboard_hooks { get; set; }
        public bool allow_network_outbound { get; set; }
    }
}
