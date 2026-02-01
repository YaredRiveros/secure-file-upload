using Microsoft.AspNetCore.Mvc;
using System.IO;

namespace SecureFileUploadDemo.Controllers
{
    public class SecureUploadController : Controller
    {
        private readonly IWebHostEnvironment _environment;
        private readonly ILogger<SecureUploadController> _logger;

        // Configuración de seguridad
        private static readonly string[] AllowedExtensions = { ".jpg", ".jpeg", ".png", ".pdf", ".txt" };
        private static readonly string[] AllowedMimeTypes = { "image/jpeg", "image/png", "application/pdf", "text/plain" };
        private const long MaxFileSize = 5 * 1024 * 1024; // 5 MB

        public SecureUploadController(IWebHostEnvironment environment, ILogger<SecureUploadController> logger)
        {
            _environment = environment;
            _logger = logger;
        }

        public IActionResult Index()
        {
            return View();
        }

        [HttpPost]
        [RequestSizeLimit(MaxFileSize)]
        public async Task<IActionResult> Upload(IFormFile file)
        {
            // ✅ SEGURO: Validaciones completas

            if (file == null || file.Length == 0)
            {
                ViewBag.Message = "Por favor selecciona un archivo";
                return View("Index");
            }

            try
            {
                // ✅ Validar tamaño del archivo
                if (file.Length > MaxFileSize)
                {
                    ViewBag.Message = $"❌ El archivo excede el tamaño máximo permitido ({MaxFileSize / 1024 / 1024} MB)";
                    return View("Index");
                }

                // ✅ Validar extensión del archivo
                var extension = Path.GetExtension(file.FileName).ToLowerInvariant();
                if (string.IsNullOrEmpty(extension) || !AllowedExtensions.Contains(extension))
                {
                    ViewBag.Message = $"❌ Tipo de archivo no permitido. Extensiones permitidas: {string.Join(", ", AllowedExtensions)}";
                    return View("Index");
                }

                // ✅ Validar tipo MIME
                if (!AllowedMimeTypes.Contains(file.ContentType.ToLowerInvariant()))
                {
                    ViewBag.Message = $"❌ Tipo de contenido no permitido: {file.ContentType}";
                    return View("Index");
                }

                // ✅ Validar contenido real del archivo (magic numbers)
                if (!ValidateFileSignature(file, extension))
                {
                    ViewBag.Message = "❌ El contenido del archivo no coincide con su extensión";
                    return View("Index");
                }

                // ✅ Generar nombre único y seguro para el archivo
                var safeFileName = $"{Guid.NewGuid()}{extension}";

                // ✅ Guardar fuera de wwwroot (no accesible directamente)
                var uploadPath = Path.Combine(_environment.ContentRootPath, "SecureUploads");
                
                if (!Directory.Exists(uploadPath))
                {
                    Directory.CreateDirectory(uploadPath);
                }

                var filePath = Path.Combine(uploadPath, safeFileName);

                // ✅ Guardar archivo
                using (var stream = new FileStream(filePath, FileMode.Create))
                {
                    await file.CopyToAsync(stream);
                }

                // ✅ Log de auditoría
                _logger.LogInformation($"Archivo subido de forma segura: {file.FileName} -> {safeFileName}");

                ViewBag.Message = $"✅ Archivo subido de forma segura";
                ViewBag.OriginalFileName = file.FileName;
                ViewBag.SafeFileName = safeFileName;
                ViewBag.Success = true;
            }
            catch (Exception ex)
            {
                _logger.LogError($"Error al subir archivo: {ex.Message}");
                ViewBag.Message = "❌ Error al procesar el archivo";
            }

            return View("Index");
        }

        // ✅ Validación de firma de archivo (magic numbers)
        private bool ValidateFileSignature(IFormFile file, string extension)
        {
            var signatures = new Dictionary<string, List<byte[]>>
            {
                { ".jpg", new List<byte[]> { new byte[] { 0xFF, 0xD8, 0xFF } } },
                { ".jpeg", new List<byte[]> { new byte[] { 0xFF, 0xD8, 0xFF } } },
                { ".png", new List<byte[]> { new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A } } },
                { ".pdf", new List<byte[]> { new byte[] { 0x25, 0x50, 0x44, 0x46 } } },
                { ".txt", new List<byte[]>() } // TXT no tiene firma específica
            };

            if (!signatures.ContainsKey(extension))
                return false;

            // TXT se valida solo por extensión
            if (extension == ".txt")
                return true;

            using (var reader = new BinaryReader(file.OpenReadStream()))
            {
                var headerBytes = reader.ReadBytes(signatures[extension][0].Length);
                
                foreach (var signature in signatures[extension])
                {
                    if (headerBytes.Take(signature.Length).SequenceEqual(signature))
                        return true;
                }
            }

            return false;
        }

        [HttpGet]
        public IActionResult Download(string fileName)
        {
            // ✅ Validar que el nombre de archivo no contenga path traversal
            if (string.IsNullOrEmpty(fileName) || fileName.Contains("..") || fileName.Contains("/") || fileName.Contains("\\"))
            {
                return BadRequest("Nombre de archivo inválido");
            }

            var uploadPath = Path.Combine(_environment.ContentRootPath, "SecureUploads");
            var filePath = Path.Combine(uploadPath, fileName);

            if (!System.IO.File.Exists(filePath))
            {
                return NotFound();
            }

            var memory = new MemoryStream();
            using (var stream = new FileStream(filePath, FileMode.Open))
            {
                stream.CopyTo(memory);
            }
            memory.Position = 0;

            var extension = Path.GetExtension(fileName).ToLowerInvariant();
            var contentType = extension switch
            {
                ".jpg" or ".jpeg" => "image/jpeg",
                ".png" => "image/png",
                ".pdf" => "application/pdf",
                ".txt" => "text/plain",
                _ => "application/octet-stream"
            };

            return File(memory, contentType, fileName);
        }
    }
}
