namespace IpShieldAnalyzer.Models
{
    public class IpCheckResponse
    {
        public string IpAddress { get; set; } = "";
        public int TrustScore { get; set; }
        public string Recommendation { get; set; } = "";
        public bool IsFallback { get; set; }
        public string Message { get; set; } = "";
    }
}