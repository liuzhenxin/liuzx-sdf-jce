package org.liuzx.jce.api;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class SvsRsaDigestBlockTest {
 @Test void encodesSha256WithoutRehashing() {
  byte[] hash = new byte[32]; java.util.Arrays.fill(hash, (byte)0x42);
  byte[] block = SdfDeviceImpl.rsaDigestBlock(hash,256);
  assertEquals(256,block.length); assertEquals(0,block[0]);assertEquals(1,block[1]);
  assertArrayEquals(hash,java.util.Arrays.copyOfRange(block,224,256));
  for(int i=2;i<204;i++) assertEquals((byte)0xff,block[i]);
  assertEquals(0,block[204]);assertEquals(0x30,block[205]);
 }
 @Test void rejectsWrongDigestAndSmallModulus() {
  assertThrows(SdfException.class,()->SdfDeviceImpl.rsaDigestBlock(new byte[31],256));
  assertThrows(IllegalArgumentException.class,()->SdfDeviceImpl.rsaDigestBlock(new byte[32],50));
 }
}
