package com.example.Hash;

import java.net.Socket;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.util.DigestUtils;

@SpringBootApplication
public class HashApplication {

	private static final String PEPPER = "MI_PEPPER_SECRETO_2026";

	public static void main(String[] args) throws Exception {

		// TAREA A
		String password = "utn_2026";

		System.out.println("Password original: " + password);

		BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

		// * usando MD5 */
		System.out.println(" ");
		System.out.println("MD 5 - HASH");
		System.out.println(" ");

		// MD5 con DigestUtils
		String hash = DigestUtils.md5DigestAsHex(password.getBytes());
		System.out.println("MD5 (DigestUtils): " + hash);

		// MD5 con MessageDigest
		String md5MessageDigest = hashWithMD5(password);
		System.out.println("MD5 (MessageDigest): " + md5MessageDigest);

		// * usando BCrypt */
		System.out.println(" ");
		System.out.println("ByCript- HASH");
		System.out.println(" ");

		// Hashear contraseña
		String hash1 = encoder.encode(password);

		System.out.println("Password original: " + password);
		System.out.println("BCrypt 1: " + hash1);

		// Verificación
		boolean match = encoder.matches(password, hash1);
		System.out.println("¿Coincide con hash1? " + match);

		// tiempos de demora
		probarCosto(password, 4);
		probarCosto(password, 10);
		probarCosto(password, 15);

		// * Usando Argon2 */
		System.out.println(" ");
		System.out.println("Argon2- HASH");
		System.out.println(" ");

		// Parámetros: saltLength, hashLength, parallelism, memory, iterations
		Argon2PasswordEncoder ArgEncoder = new Argon2PasswordEncoder(16, 32, 1, 65536, 3);

		long inicio = System.currentTimeMillis();

		String ArgHash1 = ArgEncoder.encode(password);
		String ArgHash2 = ArgEncoder.encode(password);

		long fin = System.currentTimeMillis();

		System.out.println("Password: " + password);
		System.out.println("Argon2 Hash 1: " + ArgHash1);
		System.out.println("Argon2 Hash 2: " + ArgHash2);
		System.out.println("Tiempo: " + (fin - inicio) + " ms");

		// Verificación
		boolean ArgMatch = ArgEncoder.matches(password, ArgHash1);
		System.out.println("¿Coincide con hash1? " + ArgMatch);

		// TAREA B

		System.out.println(" ");
		System.out.println("PEPPER AND SALT - HASH");
		System.out.println(" ");

		// Pepper (constante global del sistema)

		// 1. Generar salt aleatorio
		String salt = generarSalt();

		// 2. Concatenar password + salt + pepper
		String passwordFinal = password + salt + PEPPER;

		// 4. Simular "línea de base de datos"
		System.out.println("=== REGISTRO DE USUARIO ===");
		System.out.println("Password original: " + password);
		System.out.println("Salt: " + salt);
		System.out.println("Pepper: " + PEPPER);
		System.out.println("Hash final: " + passwordFinal);

		// falta hashear
	}

	// Metodo para MD5 con MessageDigest
	public static String hashWithMD5(String input) throws NoSuchAlgorithmException {
		MessageDigest md = MessageDigest.getInstance("MD5");
		byte[] hashBytes = md.digest(input.getBytes());

		StringBuilder hexString = new StringBuilder();
		for (byte b : hashBytes) {
			String hex = Integer.toHexString(0xff & b);
			if (hex.length() == 1)
				hexString.append('0');
			hexString.append(hex);
		}

		return hexString.toString();
	}

	// Metodo para Bcrypt para mostrar tiempos de demora
	public static void probarCosto(String password, int rounds) throws Exception {

		BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(rounds);

		long inicio = System.currentTimeMillis();

		String hash = encoder.encode(password);

		long fin = System.currentTimeMillis();

		System.out.println("Rounds: " + rounds);
		System.out.println("Hash: " + hash);
		System.out.println("Tiempo: " + (fin - inicio) + " ms");
		System.out.println("-----------------------------");

	}

	// Generar salt aleatorio
	public static String generarSalt() {
		byte[] saltBytes = new byte[16];
		SecureRandom random = new SecureRandom();
		random.nextBytes(saltBytes);
		return Base64.getEncoder().encodeToString(saltBytes);
	}
}
