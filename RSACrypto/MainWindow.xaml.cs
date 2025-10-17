using Microsoft.Win32;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using static System.Net.Mime.MediaTypeNames;

namespace RSACrypto
{

    public class RSAEncryption
    {
        private BigInteger n;
        private BigInteger e;
        private BigInteger d;
        private BigInteger phi;

        public BigInteger PublicKey => e;
        public BigInteger PrivateKey => d;
        public BigInteger Modulus => n;

        public void GenerateKeys()
        {
            BigInteger p = GeneratePrimeNumber();
            BigInteger q = GeneratePrimeNumber();

            while (p == q)
            {
                q = GeneratePrimeNumber();
            }

            n = p * q;

            phi = (p - 1) * (q - 1);

            e = ChoosePublicKey(phi);
            d = CalculatePrivateKey(e, phi);
        }

        public string Encrypt(string plainText)
        {
            List<BigInteger> encryptedBlocks = [];

            foreach (char character in plainText)
            {
                BigInteger m = (BigInteger)character;
                BigInteger c = ModularExponentiation(m, e, n);
                encryptedBlocks.Add(c);
            }

            return string.Join(" ", encryptedBlocks);
        }

        public string Decrypt(string encryptedText)
        {
            string[] encryptedBlocks = encryptedText.Split(' ');
            StringBuilder decryptedText = new();

            foreach (string block in encryptedBlocks)
            {
                if (string.IsNullOrWhiteSpace(block)) continue;

                BigInteger c = BigInteger.Parse(block);
                BigInteger m = ModularExponentiation(c, d, n);

                char character = (char)(int)m;
                decryptedText.Append(character);
            }

            return decryptedText.ToString();
        }

        private BigInteger GeneratePrimeNumber()
        {
            while (true)
            {
                byte[] bytes = RandomNumberGenerator.GetBytes(4);
                uint candidate = BitConverter.ToUInt32(bytes, 0);
                candidate %= 65536;

                if (FermatTest(candidate, 10))
                {
                    return candidate;
                }
            }
            
        }

        private bool FermatTest(BigInteger n, int iterations)
        {
            if (n == 2 || n == 3) return true;
            if (n < 2 || n % 2 == 0) return false;

            Random rand = new();

            for (int i = 0; i < iterations; i++)
            {
                BigInteger b = rand.Next(2, (int)n - 1);

                if (ModularExponentiation(b, n - 1, n) != 1)
                    return false;
            }

            return true;
        }

        private BigInteger ChoosePublicKey(BigInteger phi)
        {
            Random rand = new();
            BigInteger candidate;

            BigInteger phiMinusOneSafe = GetMaxSafeValue(phi);

            do
            {
                candidate = rand.Next(3, (int)phiMinusOneSafe);
            }
            while (!IsValidKey(candidate, phi));

            return candidate;
        }

        private BigInteger GetMaxSafeValue(BigInteger phi)
        {
            BigInteger phiMinusOne = phi - 1;

            if (phiMinusOne <= int.MaxValue)
            {
                return phiMinusOne;
            }
            else
            {
                return int.MaxValue / 2;
            }
        }

        private BigInteger CalculatePrivateKey(BigInteger e, BigInteger phi)
        {
            BigInteger x, y;
            ExtendedGCD(e, phi, out x, out y);

            if (x < 0)
                x += phi;

            return x;
        }

        private void ExtendedGCD(BigInteger a, BigInteger b, out BigInteger x, out BigInteger y)
        {
            BigInteger x0 = 1, x1 = 0;
            BigInteger y0 = 0, y1 = 1;
            BigInteger q, r;

            BigInteger a0 = a;
            BigInteger b0 = b;

            while (b != 0)
            {
                q = a / b;
                r = a % b;

                BigInteger x_temp = x1;
                BigInteger y_temp = y1;

                x1 = x0 - q * x1;
                y1 = y0 - q * y1;

                x0 = x_temp;
                y0 = y_temp;

                a = b;
                b = r;
            }

            x = x0;
            y = y0;
        }

        private BigInteger ModularExponentiation(BigInteger baseValue, BigInteger exponent, BigInteger modulus)
        {
            if (modulus == 1) return 0;

            BigInteger result = 1;
            baseValue %= modulus;

            while (exponent > 0)
            {
                if (exponent % 2 == 1)
                    result = (result * baseValue) % modulus;

                exponent >>= 1;
                baseValue = (baseValue * baseValue) % modulus;
            }

            return result;
        }

        private bool IsValidKey(BigInteger e, BigInteger phi)
        {
            if (e >= phi)
                return false;

            if (BigInteger.GreatestCommonDivisor(e, phi) != 1)
                return false;
            return true;
        }

    }

    /// <summary>
    /// Interaction logic for MainWindow.xaml
    /// </summary>
    public partial class MainWindow : Window
    {
        public RSAEncryption rsa = new();

        public MainWindow()
        {
            InitializeComponent();
            rsa.GenerateKeys();
            OpenKey.Text = rsa.PublicKey.ToString("D");
            CloseKey.Text = rsa.PrivateKey.ToString("D");
        }
        private void GenerateKey_Click(object sender, RoutedEventArgs e)
        {
            rsa.GenerateKeys();

            OpenKey.Text = rsa.PublicKey.ToString("D"); 
            CloseKey.Text = rsa.PrivateKey.ToString("D");
        }

        private void Encrypt_Click(object sender, RoutedEventArgs e)
        {
            string text = ClearTextField.Text;
            string encrypted = rsa.Encrypt(text);
            EncryptedTextField.Text = encrypted;
        }

        private void Decrypt_Click(object sender, RoutedEventArgs e)
        {
            string encrypted = EncryptedTextField.Text;
            string text = rsa.Decrypt(encrypted);
            ClearTextField.Text = text;
        }

        private void ImportClearText_Click(object sender, RoutedEventArgs e)
        {
            string text = "";
            LoadTextFromFile(ref text);

            ClearTextField.Text = text;
        }

        private void ExportClearText_Click(object sender, RoutedEventArgs e)
        {
            var text = ClearTextField.Text;
            SaveTextInFile(text);
        }

        private void ImportEncryptedText_Click(object sender, RoutedEventArgs e)
        {
            string text = "";
            LoadTextFromFile(ref text);

            EncryptedTextField.Text = text;
        }

        private void ExportEncryptedText_Click(object sender, RoutedEventArgs e)
        {
            var text = EncryptedTextField.Text;
            SaveTextInFile(text);
        }

        private void ImportKey_Click(object sender, RoutedEventArgs e)
        {
            string text = "";
            LoadTextFromFile(ref text);

            string[] keys = text.Split('\n');

            OpenKey.Text = keys[0];
            CloseKey.Text = keys[1];
        }

        private void ExportKey_Click(object sender, RoutedEventArgs e)
        {
            string keys = OpenKey.Text + '\n' + CloseKey.Text;
            SaveTextInFile(keys);

        }

        private static void SaveTextInFile(string text)
        {
            try
            {
                var saveFileDialog = new SaveFileDialog
                {
                    Filter = "Текстовые файлы (*.txt)|*.txt|Все файлы (*.*)|*.*",
                    DefaultExt = ".txt",
                    FileName = "текст.txt"
                };

                if (saveFileDialog.ShowDialog() == true)
                {
                    File.WriteAllText(saveFileDialog.FileName, text);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Ошибка сохранения: {ex.Message}", "Ошибка",
                    MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private static void LoadTextFromFile(ref string text)
        {
            try
            {
                var openFileDialog = new OpenFileDialog
                {
                    Filter = "Текстовые файлы (*.txt)|*.txt|Все файлы (*.*)|*.*",
                    DefaultExt = ".txt"
                };

                if (openFileDialog.ShowDialog() == true)
                {
                    text = File.ReadAllText(openFileDialog.FileName);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Ошибка загрузки: {ex.Message}", "Ошибка",
                    MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }
}