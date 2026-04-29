using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;

namespace FirstCoreWebApp.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class AuthController : ControllerBase
    {
        private readonly AppDbContext _context;

        public AuthController(AppDbContext context)
        {
            _context = context;
        }

        [HttpPost("registered")]
        public async Task<IActionResult> Registered(Register reg)
        {
            //Email Validatio
            if(!Regex.IsMatch(reg.Email, @"^[^@\s]+@[^@\s]+\.[^@\s]+$"))
            {
                return BadRequest("Invalid Email Format");
            }

            //Duplicate Email
            if(_context.Users.Any(u=>u.Email == reg.Email))
            {
                return BadRequest("Email Already Exists");
            }

            if(!(IsValidaPassword(reg.Password)))
            {
                return BadRequest("Password must be at least 8 characters and include uppercase, lowercase, number, and special character");
            }

            string hashPswd = BCrypt.Net.BCrypt.HashPassword(reg.Password);

            var user = new User
            {
                Name = reg.Name,
                Email = reg.Email,
                PasswordHash = hashPswd
            };
            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            return StatusCode(201, new
            {
                message = "User Registered Successfully",
                userId = user.Id
            });

        }

        private bool IsValidaPassword(string password)
        {
            if(password.Length < 8)
            {
                return false;
            }
            if(!Regex.IsMatch(password, @"[A-Z]"))
            {
                return false;
            }
            if (!Regex.IsMatch(password, @"[a-z]"))
            {
                return false;
            }
            if (!Regex.IsMatch(password, @"[0-9]"))
            {
                return false;
            }
            if (!Regex.IsMatch(password, @"[\W_]"))
                return false;

            return true;
        }
    }
}
