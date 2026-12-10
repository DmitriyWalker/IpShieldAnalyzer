using System.Net.Http.Json;
using IpShieldAnalyzer.Models;

namespace IpShieldAnalyzer.Services
{
    public class IpReputationService
    {
        private readonly HttpClient _httpClient;
        private readonly string _dadataKey = Environment.GetEnvironmentVariable("DADATA_KEY") ?? "";

        // Локальный чёрный список известных плохих диапазонов
        private static readonly HashSet<string> _blacklistedRanges = new()
        {
            "185.220.101", "185.220.102", "185.220.103",
            "104.244.76", "104.244.77", "104.244.78",
            "91.219.236", "91.219.237",
            "185.56.80", "185.56.81",
            "23.129.64", "23.129.65", "23.129.66",
            "52.94.236", "52.94.237",
            "54.239.28", "54.239.29",
            "35.186.224", "35.186.225"
        };

        public IpReputationService(HttpClient httpClient)
        {
            _httpClient = httpClient;
            _httpClient.Timeout = TimeSpan.FromSeconds(3);
        }

        public async Task<IpCheckResponse> CheckIpAsync(string ip)
        {
            // 1. Валидация
            if (string.IsNullOrWhiteSpace(ip) || !System.Net.IPAddress.TryParse(ip, out _))
            {
                return new IpCheckResponse
                {
                    IpAddress = ip,
                    Message = "Invalid IP format",
                    TrustScore = 0,
                    Recommendation = "BLOCK"
                };
            }

            // 2. Локальный чёрный список (мгновенно, без интернета)
            if (_blacklistedRanges.Any(range => ip.StartsWith(range)))
            {
                return new IpCheckResponse
                {
                    IpAddress = ip,
                    TrustScore = 30,
                    Recommendation = "BLOCK",
                    IsFallback = false,
                    Message = "Blocked by local blacklist (known Tor/VPN range)"
                };
            }

            // 3. Основной источник — ipwho.is
            try
            {
                var data = await _httpClient.GetFromJsonAsync<IpWhoIsData>(
                    $"https://ipwho.is/{ip}?fields=success,type,connection,country,city");

                if (data != null && data.Success)
                {
                    return BuildResponse(ip, data, "ipwho.is");
                }
            }
            catch { /* ipwho.is недоступен — пробуем DaData */ }

            // 4. Резервный источник — DaData
            try
            {
                var dadataData = await GetDadataData(ip);
                if (dadataData != null)
                {
                    string country = dadataData.Locations?.FirstOrDefault()?.Country ?? "";
                    return BuildFallbackResponse(ip, country, "DaData (limited)");
                }
            }
            catch { /* DaData тоже недоступен */ }

            // 5. Последний fallback
            return BuildFullFallback(ip);
        }

        private IpCheckResponse BuildResponse(string ip, IpWhoIsData data, string source)
        {
            int score = 100;
            var penalties = new List<string>();

            if (data.Connection?.Proxy == true || data.Connection?.Vpn == true || data.Connection?.Tor == true)
            {
                score -= 40;
                penalties.Add("proxy/vpn/tor");
            }
            if (data.Connection?.Hosting == true)
            {
                score -= 30;
                penalties.Add("hosting");
            }
            if (data.Connection?.Mobile == true)
            {
                score -= 10;
                penalties.Add("mobile");
            }

            string geoRisk = "LOW";
            var highRiskCountries = new HashSet<string> { "CN", "RU", "IR", "KP", "SY" };
            if (data.CountryCode != null && highRiskCountries.Contains(data.CountryCode.ToUpper()))
            {
                score -= 10;
                penalties.Add("high-risk country");
                geoRisk = "HIGH";
            }

            score = Math.Max(0, score);
            string recommendation = score >= 70 ? "ALLOW" : score >= 40 ? "CHALLENGE" : "BLOCK";

            return new IpCheckResponse
            {
                IpAddress = ip,
                TrustScore = score,
                Recommendation = recommendation,
                IsFallback = false,
                Message = $"Source: {source}, Country: {data.Country}, City: {data.City}, Risk: {geoRisk}, Penalties: {(penalties.Count > 0 ? string.Join(", ", penalties) : "none")}"
            };
        }

        private IpCheckResponse BuildFallbackResponse(string ip, string country, string source)
        {
            int score = 70;
            string geoRisk = "UNKNOWN";

            var highRiskCountries = new HashSet<string> { "Китай", "Иран", "КНДР", "Сирия" };
            if (country != null && highRiskCountries.Contains(country))
            {
                score -= 10;
                geoRisk = "HIGH";
            }

            return new IpCheckResponse
            {
                IpAddress = ip,
                TrustScore = score,
                Recommendation = "CHALLENGE",
                IsFallback = true,
                Message = $"Source: {source}, Country: {country ?? "unknown"}, Risk: {geoRisk}"
            };
        }

        private IpCheckResponse BuildFullFallback(string ip)
        {
            return new IpCheckResponse
            {
                IpAddress = ip,
                TrustScore = 70,
                Recommendation = "CHALLENGE",
                IsFallback = true,
                Message = "All sources unavailable, using safe defaults"
            };
        }

        private async Task<DadataResponse?> GetDadataData(string ip)
{
    if (string.IsNullOrEmpty(_dadataKey)) return null;
    var request = new HttpRequestMessage(HttpMethod.Post, "https://suggestions.dadata.ru/...");
            request.Headers.Add("Authorization", $"Token {_dadataKey}");
            request.Headers.Add("Content-Type", "application/json");
            request.Content = new StringContent($"{{\"ip\":\"{ip}\"}}", System.Text.Encoding.UTF8, "application/json");

            var response = await _httpClient.SendAsync(request);
            if (response.IsSuccessStatusCode)
            {
                return await response.Content.ReadFromJsonAsync<DadataResponse>();
            }
            return null;
        }
    }

    // Модели для ipwho.is
    internal class IpWhoIsData
    {
        public bool Success { get; set; }
        public string Type { get; set; } = "";
        public string Country { get; set; } = "";
        public string CountryCode { get; set; } = "";
        public string City { get; set; } = "";
        public ConnectionInfo Connection { get; set; } = new();
    }

    internal class ConnectionInfo
    {
        public string Type { get; set; } = "";
        public bool Proxy { get; set; }
        public bool Vpn { get; set; }
        public bool Tor { get; set; }
        public bool Hosting { get; set; }
        public bool Mobile { get; set; }
    }

    // Модели для DaData
    internal class DadataResponse
    {
        public List<DadataLocation> Locations { get; set; } = new();
    }

    internal class DadataLocation
    {
        public string Country { get; set; } = "";
    }
}