package ru.opendeg.qrpass.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import ru.opendeg.qrpass.core.UserProfile

@Composable
fun AuthScreen(
    savedProfile: UserProfile?,
    isRejected: Boolean,
    authError: String?,
    onRegister: (firstName: String, lastName: String, pin: String) -> Unit,
    onLogin: (firstName: String, lastName: String, pin: String) -> Unit
) {
    var selectedTab by remember(savedProfile) {
        mutableIntStateOf(if (savedProfile != null) 0 else 1)
    }
    var firstName by remember(savedProfile) {
        mutableStateOf(savedProfile?.firstName.orEmpty())
    }
    var lastName by remember(savedProfile) {
        mutableStateOf(savedProfile?.lastName.orEmpty())
    }
    var pin by remember { mutableStateOf("") }

    Scaffold(
        containerColor = AppColors.Background
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Spacer(Modifier.height(12.dp))
            Text(
                text = "Локальный QR-пропуск",
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.Bold,
                color = AppColors.Primary
            )
            Text(
                text = "Автономная идентификация и проверка с криптографическим шифрованием параметров устройства и BLE-меткой. Работает без интернета.",
                style = MaterialTheme.typography.bodyMedium,
                color = AppColors.TextSecondary
            )

            if (isRejected) {
                StatusPill(
                    text = "На устройстве активна BLE-метка: ОТКЛОНЕНО до подключения к интернету",
                    bgColor = AppColors.RejectedBg,
                    fgColor = AppColors.RejectedFg
                )
            }

            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = AppColors.Surface),
                border = BorderStroke(1.dp, AppColors.Border),
                shape = RoundedCornerShape(16.dp)
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    if (savedProfile != null) {
                        TabRow(selectedTabIndex = selectedTab) {
                            Tab(
                                selected = selectedTab == 0,
                                onClick = { selectedTab = 0 },
                                text = { Text("Вход") }
                            )
                            Tab(
                                selected = selectedTab == 1,
                                onClick = { selectedTab = 1 },
                                text = { Text("Новая регистрация") }
                            )
                        }
                        Spacer(Modifier.height(16.dp))
                    } else {
                        Text(
                            text = "Регистрация локального профиля",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Spacer(Modifier.height(12.dp))
                    }

                    if (savedProfile != null && selectedTab == 0) {
                        Text(
                            text = "Сохранённый профиль: ${savedProfile.fullName}",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium,
                            color = AppColors.Primary
                        )
                        Spacer(Modifier.height(8.dp))
                    }

                    OutlinedTextField(
                        value = firstName,
                        onValueChange = { firstName = it },
                        label = { Text("Имя") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = lastName,
                        onValueChange = { lastName = it },
                        label = { Text("Фамилия") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = pin,
                        onValueChange = { pin = it },
                        label = { Text("Локальный PIN-код (от 4 цифр/символов)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                        modifier = Modifier.fillMaxWidth()
                    )

                    if (!authError.isNullOrBlank()) {
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = authError,
                            style = MaterialTheme.typography.bodySmall,
                            color = AppColors.RejectedFg
                        )
                    }

                    Spacer(Modifier.height(16.dp))
                    val isLoginFlow = savedProfile != null && selectedTab == 0
                    Button(
                        onClick = {
                            if (isLoginFlow) {
                                onLogin(firstName, lastName, pin)
                            } else {
                                onRegister(firstName, lastName, pin)
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(50.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = AppColors.Primary)
                    ) {
                        Text(if (isLoginFlow) "Войти локально" else "Зарегистрироваться и войти")
                    }
                }
            }

            Row(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "Все данные профиля и ключи хранятся только локально в EncryptedSharedPreferences. Сетевые разрешения приложением не запрашиваются.",
                    style = MaterialTheme.typography.bodySmall,
                    color = AppColors.TextSecondary
                )
            }
        }
    }
}
