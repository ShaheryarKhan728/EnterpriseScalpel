using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace TraceMatrix
{
    public class GenerateRequest
    {
        [JsonPropertyName("repositories")]
        public List<string> Repositories { get; set; }

        [JsonPropertyName("requirementIds")]
        public List<string> RequirementIds { get; set; }

        [JsonPropertyName("format")]
        public string Format { get; set; }

        [JsonPropertyName("requirementPattern")]
        public string RequirementPattern { get; set; }

        [JsonPropertyName("pmPlatform")]
        public string? PmPlatform { get; set; }
    }
}