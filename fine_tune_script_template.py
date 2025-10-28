
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer, TrainingArguments, Trainer, DataCollatorForLanguageModeling
from datasets import Dataset
from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training

# --- Configuration ---
# TODO: Replace with your chosen base model
BASE_MODEL_ID = "mistralai/Mistral-7B-v0.1" 
# Or "meta-llama/Llama-2-7b-hf" if you have access, or "microsoft/phi-3-mini-4k-instruct"

# TODO: Define the path to your prepared dataset (e.g., JSON file)
# For demonstration, we'll create a dummy dataset.
# Your actual dataset should be in a format suitable for instruction tuning.
# Example: [{"instruction": "...", "input": "...", "output": "..."}, ...]
DATASET_PATH = "path/to/your/fine_tuning_data.json" 

# Fine-tuning parameters
LORA_R = 8
LORA_ALPHA = 16
LORA_DROPOUT = 0.05
LORA_TARGET_MODULES = ["q_proj", "v_proj"] # Common for Mistral/Llama models

# Training arguments
OUTPUT_DIR = "./fine_tuned_model"
PER_DEVICE_TRAIN_BATCH_SIZE = 4
GRADIENT_ACCUMULATION_STEPS = 4
OPTIMIZER = "paged_adamw_8bit" # Use 8-bit optimizer for memory efficiency
SAVE_STEPS = 500
LOGGING_STEPS = 50
LEARNING_RATE = 2e-4
TRAINING_EPOCHS = 3
FP16 = True # Use mixed precision training if your GPU supports it
MAX_SEQ_LEN = 512 # Adjust based on your data and GPU memory

# --- 1. Load Base Model and Tokenizer ---
print(f"Loading base model: {BASE_MODEL_ID}...")
tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL_ID)
# Add a pad token if it doesn't exist, and set it to the EOS token
if tokenizer.pad_token is None:
    tokenizer.pad_token = tokenizer.eos_token

model = AutoModelForCausalLM.from_pretrained(
    BASE_MODEL_ID,
    load_in_8bit=True, # Load in 8-bit for memory efficiency
    torch_dtype=torch.float16,
    device_map="auto",
)

# Prepare model for k-bit training (quantization)
model = prepare_model_for_kbit_training(model)

# --- 2. Setup LoRA Configuration ---
print("Setting up LoRA configuration...")
lora_config = LoraConfig(
    r=LORA_R,
    lora_alpha=LORA_ALPHA,
    target_modules=LORA_TARGET_MODULES,
    lora_dropout=LORA_DROPOUT,
    bias="none",
    task_type="CAUSAL_LM",
)

# Get PEFT model
model = get_peft_model(model, lora_config)
model.print_trainable_parameters()

# --- 3. Prepare Dataset ---
print("Preparing dataset...")

# TODO: Replace this dummy dataset with your actual loaded and processed data
# Your data should be a list of dictionaries, where each dictionary represents an example.
# For instruction tuning, you'll typically concatenate instruction, input, and output.
# Example: "### Instruction:\n{instruction}\n### Input:\n{input}\n### Output:\n{output}"
# Or for conversational: [{"role": "user", "content": "..."}, {"role": "assistant", "content": "..."}]

# Dummy data for demonstration
dummy_data = [
    {"text": "### Instruction:\nGenerate attack vectors for the goal: 'Compromise IoT smart lock'\n### Input:\n\n### Output:\n1. Exploit weak default credentials\n2. Bypass physical security measures"},
    {"text": "### Instruction:\nElaborate on 'Exploit weak default credentials'\n### Input:\n\n### Output:\nDescription: Attacker gains access by using factory default usernames and passwords."},
    {"text": "### Instruction:\nGenerate attack vectors for the goal: 'Gain unauthorized access to corporate network'\n### Input:\n\n### Output:\n1. Phishing attack\n2. Exploit unpatched software vulnerabilities"},
]

# Convert to Hugging Face Dataset format
dataset = Dataset.from_list(dummy_data)

# Tokenize the dataset
def tokenize_function(examples):
    # Ensure truncation and padding are handled correctly
    return tokenizer(
        examples["text"],
        truncation=True,
        max_length=MAX_SEQ_LEN,
        padding="max_length" # Pad to max_length for consistent batching
    )

tokenized_dataset = dataset.map(tokenize_function, batched=True, remove_columns=["text"])

# Data collator for language modeling (pads and creates attention masks)
data_collator = DataCollatorForLanguageModeling(tokenizer=tokenizer, mlm=False)

# --- 4. Define Training Arguments ---
print("Defining training arguments...")
training_args = TrainingArguments(
    output_dir=OUTPUT_DIR,
    per_device_train_batch_size=PER_DEVICE_TRAIN_BATCH_SIZE,
    gradient_accumulation_steps=GRADIENT_ACCUMULATION_STEPS,
    optim=OPTIMIZER,
    save_steps=SAVE_STEPS,
    logging_steps=LOGGING_STEPS,
    learning_rate=LEARNING_RATE,
    num_train_epochs=TRAINING_EPOCHS,
    fp16=FP16,
    # Add more arguments as needed, e.g., evaluation_strategy, warmup_steps
)

# --- 5. Create Trainer and Start Training ---
print("Starting training...")
trainer = Trainer(
    model=model,
    train_dataset=tokenized_dataset,
    args=training_args,
    data_collator=data_collator,
)

# Disable cache for training
model.config.use_cache = False

trainer.train()

# --- 6. Save Fine-tuned Model ---
print(f"Saving fine-tuned model to {OUTPUT_DIR}...")
trainer.save_model(OUTPUT_DIR)
tokenizer.save_pretrained(OUTPUT_DIR)

print("Fine-tuning complete! Model saved.")
print("Next steps: You can now load this fine-tuned model for inference.")
print("Example loading: ")
print("from transformers import AutoModelForCausalLM, AutoTokenizer")
print("from peft import PeftModel, PeftConfig")
print("")
print("config = PeftConfig.from_pretrained(\"./fine_tuned_model\")")
print("model = AutoModelForCausalLM.from_pretrained(config.base_model_name_or_path, return_dict=True, load_in_8bit=True)")
print("tokenizer = AutoTokenizer.from_pretrained(config.base_model_name_or_path)")
print("model = PeftModel.from_pretrained(model, \"./fine_tuned_model\")")
print("model.eval()")
print("")
print("text = \"### Instruction:\nGenerate attack vectors for the goal: 'Compromise IoT smart lock'\n### Input:\n\n### Output:\n""")
print("inputs = tokenizer(text, return_tensors=\"pt\").to(\"cuda\")")
print("outputs = model.generate(**inputs, max_new_tokens=100)")
print("print(tokenizer.decode(outputs[0], skip_special_tokens=True))")
