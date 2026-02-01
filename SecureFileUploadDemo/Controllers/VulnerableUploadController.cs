using Microsoft.AspNetCore.Mvc;
using System.IO;

namespace SecureFileUploadDemo.Controllers
{
    public class VulnerableUploadController : Controller
    {
        private readonly IWebHostEnvironment _environment;

        public VulnerableUploadController(IWebHostEnvironment environment)
        {
            _environment = environment;
        }

        public IActionResult Index()
        {
            return View();
        }

        [HttpPost]
        public async Task<IActionResult> Upload(IFormFile file)
        {
            // ❌ VULNERABLE: Sin validación de tipo de archivo
            // ❌ VULNERABLE: Sin validación de tamaño
            // ❌ VULNERABLE: Usa el nombre original del archivo sin sanitizar
            // ❌ VULNERABLE: Guarda en una carpeta accesible públicamente

            if (file == null || file.Length == 0)
            {
                ViewBag.Message = "Por favor selecciona un archivo";
                return View("Index");
            }

            try
            {
                // VULNERABLE: Usar el nombre de archivo original sin sanitizar
                var fileName = file.FileName;

                // VULNERABLE: Guardar en wwwroot (accesible públicamente)
                var uploadPath = Path.Combine(_environment.WebRootPath, "uploads");
                
                if (!Directory.Exists(uploadPath))
                {
                    Directory.CreateDirectory(uploadPath);
                }

                var filePath = Path.Combine(uploadPath, fileName);

                // VULNERABLE: Sin verificación de contenido real del archivo
                using (var stream = new FileStream(filePath, FileMode.Create))
                {
                    await file.CopyToAsync(stream);
                }

                ViewBag.Message = $"✅ Archivo subido: {fileName}";
                ViewBag.FilePath = $"/uploads/{fileName}";
                ViewBag.Success = true;
            }
            catch (Exception ex)
            {
                ViewBag.Message = $"❌ Error: {ex.Message}";
            }

            return View("Index");
        }
    }
}
