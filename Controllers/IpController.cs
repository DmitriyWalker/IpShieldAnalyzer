using Microsoft.AspNetCore.Mvc;
using IpShieldAnalyzer.Models;
using IpShieldAnalyzer.Services;

namespace IpShieldAnalyzer.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class IpController : ControllerBase
    {
        private readonly IpReputationService _service;

        public IpController(IpReputationService service)
        {
            _service = service;
        }

        // GET: /api/ip/8.8.8.8
        [HttpGet("{ip}")]
        public async Task<ActionResult<IpCheckResponse>> Get(string ip)
        {
            var result = await _service.CheckIpAsync(ip);
            return Ok(result);
        }

        // POST: /api/ip  { "ip": "8.8.8.8" }
        [HttpPost]
        public async Task<ActionResult<IpCheckResponse>> Post([FromBody] IpCheckRequest request)
        {
            var result = await _service.CheckIpAsync(request.Ip);
            return Ok(result);
        }
    }
}