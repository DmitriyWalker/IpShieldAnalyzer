using Microsoft.AspNetCore.Mvc;
using IpShieldAnalyzer.Models;
using IpShieldAnalyzer.Services;

namespace IpShieldAnalyzer.Controllers
{
    /// <summary>
    /// Контроллер для проверки репутации IP-адресов
    /// </summary>
    [ApiController]
    [Route("api/[controller]")]
    [Produces("application/json")]
    public class IpController : ControllerBase
    {
        private readonly IpReputationService _service;

        public IpController(IpReputationService service)
        {
            _service = service;
        }

        /// <summary>
        /// Проверяет репутацию IP-адреса по GET-запросу
        /// </summary>
        /// <param name="ip">IP-адрес для проверки (IPv4 или IPv6)</param>
        /// <returns>JSON с индексом доверия, рекомендацией и деталями</returns>
        /// <response code="200">Успешная проверка. Возвращает trustScore, recommendation и детали</response>
        [HttpGet("{ip}")]
        [ProducesResponseType(typeof(IpCheckResponse), StatusCodes.Status200OK)]
        public async Task<ActionResult<IpCheckResponse>> Get(string ip)
        {
            var result = await _service.CheckIpAsync(ip);
            return Ok(result);
        }

        /// <summary>
        /// Проверяет репутацию IP-адреса по POST-запросу
        /// </summary>
        /// <param name="request">JSON-объект с полем ip</param>
        /// <returns>JSON с индексом доверия, рекомендацией и деталями</returns>
        /// <response code="200">Успешная проверка. Возвращает trustScore, recommendation и детали</response>
        [HttpPost]
        [ProducesResponseType(typeof(IpCheckResponse), StatusCodes.Status200OK)]
        public async Task<ActionResult<IpCheckResponse>> Post([FromBody] IpCheckRequest request)
        {
            var result = await _service.CheckIpAsync(request.Ip);
            return Ok(result);
        }
    }
}