package com.example.demo;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.util.DigestUtils;



@SpringBootApplication
public class DemoApplication {

	private static String contraseña = "AD345678";
	private static final String PEPPER = "SecretPepper123";

	public static void main(String[] args) {
		SpringApplication.run(DemoApplication.class, args);

		cifradoMD5(contraseña);
		cifradoBCrypt(contraseña, 4);
		cifradoBCrypt(contraseña, 10);
		cifradoBCrypt(contraseña, 15);
		cifradoArgon2(contraseña, 1);
		cifradoArgon2(contraseña, 2);
		cifradoArgon2(contraseña, 3);

		registroConSaltPepper(contraseña);

	}

	

	public static void cifradoMD5(String c){
		String hash = DigestUtils.md5DigestAsHex(c.getBytes(StandardCharsets.UTF_8));
		
		System.out.println("MD5 : " + hash);
	}

	public static void cifradoBCrypt(String c, int ronda){
		BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(ronda);

		long inicio = System.currentTimeMillis();

		String hash = encoder.encode(c);

		long fin = System.currentTimeMillis();


		System.out.println("BCrypt : " + hash + ", Rounds : " + ronda + ", Tiempo : "+(fin - inicio) + " ms");
	}

	public static void cifradoArgon2(String c, int ronda){
		byte[] salt = new byte[16];

		new SecureRandom().nextBytes(salt); 
		
		Argon2Parameters.Builder builder = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
												.withSalt(salt)
												.withIterations(ronda)
												.withMemoryAsKB(65536)
												.withParallelism(1);
		
		Argon2BytesGenerator generator = new Argon2BytesGenerator();
		generator.init(builder.build());

		byte[] result = new byte[32];
		generator.generateBytes(c.getBytes(StandardCharsets.UTF_8), result);

		String hash = bytesToHex(result);

		System.out.println("Ronda : " + ronda + ", Argon2 : " + hash);
	}

	public static String bytesToHex(byte[] bytes) {
    StringBuilder hex = new StringBuilder();
    for (byte b : bytes) {
        hex.append(String.format("%02x", b));
    }
    	return hex.toString();
	}

	public static void registroConSaltPepper(String password){
		byte[] saltByte = new byte[16];
		new SecureRandom().nextBytes(saltByte);
		String salt = bytesToHex(saltByte);

		String combinacion = password + salt + PEPPER;
		String hash = DigestUtils.md5DigestAsHex(combinacion.getBytes(StandardCharsets.UTF_8));

		System.out.println("Registro con salt y pepper");
		System.out.println("Hash : " + hash);
		System.out.println("Salt : " + salt);
		System.out.println("Pepper : " + PEPPER);


	}




}
