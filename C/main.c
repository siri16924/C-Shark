#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <semaphore.h>
#include <string.h>
#include <unistd.h>

#define MAX_CAPACITY 25
#define SOFA_CAPACITY 4
#define NUM_CHEFS 4
#define NUM_OVENS 4
#define MAX_CUSTOMERS 1000

typedef struct {
    int customer_id;
    int arrival_time;
} CustomerInfo;

typedef struct {
    int customer_id;
    int in_sofa_queue;
    int seated;
} SofaEntry;


// Global state
int customers_in_bakery = 0;
SofaEntry sofa_queue[MAX_CUSTOMERS];
int sofa_front = 0, sofa_rear = 0;
int standing_queue[MAX_CUSTOMERS];
int standing_front = 0, standing_rear = 0;
int seated_count = 0;

// Customer ID mapping
int customer_id_map[MAX_CUSTOMERS];  // Maps customer ID to index
int customer_id_reverse[MAX_CUSTOMERS];  // Maps index to customer ID
int next_customer_index = 0;
pthread_mutex_t mapping_mutex = PTHREAD_MUTEX_INITIALIZER;

int get_customer_index(int customer_id) {
    pthread_mutex_lock(&mapping_mutex);
    // Check if already mapped
    for (int i = 0; i < next_customer_index; i++) {
        if (customer_id_reverse[i] == customer_id) {
            pthread_mutex_unlock(&mapping_mutex);
            return i;
        }
    }
    // Create new mapping
    int idx = next_customer_index++;
    customer_id_reverse[idx] = customer_id;
    pthread_mutex_unlock(&mapping_mutex);
    return idx;
}

// Customer states
int customer_needs_baking[MAX_CUSTOMERS];
int customer_baking_started[MAX_CUSTOMERS];
int customer_baking_done[MAX_CUSTOMERS];
int customer_paid[MAX_CUSTOMERS];
int customer_payment_started[MAX_CUSTOMERS];
int customer_payment_done[MAX_CUSTOMERS];
int customer_being_paid[MAX_CUSTOMERS];
int assigned_chef[MAX_CUSTOMERS];

// Synchronization
pthread_mutex_t bakery_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t sofa_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t output_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t cash_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t baking_mutex = PTHREAD_MUTEX_INITIALIZER;

sem_t oven_sem;

int simulation_time = 0;
pthread_mutex_t time_mutex = PTHREAD_MUTEX_INITIALIZER;
int simulation_running = 1;
int active_customers = 0;
pthread_mutex_t active_mutex = PTHREAD_MUTEX_INITIALIZER;

void print_event(int time, const char* type, int id, const char* action) {
    pthread_mutex_lock(&output_mutex);
    printf("%d %s %d %s\n", time, type, id, action);
    fflush(stdout);
    pthread_mutex_unlock(&output_mutex);
}

void print_event_with_customer(int time, const char* type, int id, const char* action, int cust_id) {
    pthread_mutex_lock(&output_mutex);
    printf("%d %s %d %s %d\n", time, type, id, action, cust_id);
    fflush(stdout);
    pthread_mutex_unlock(&output_mutex);
}

void wait_until_time(int target_time) {
    while (1) {
        pthread_mutex_lock(&time_mutex);
        int current = simulation_time;
        pthread_mutex_unlock(&time_mutex);
        if (current >= target_time) break;
        usleep(1000);
    }
}

int get_time() {
    pthread_mutex_lock(&time_mutex);
    int t = simulation_time;
    pthread_mutex_unlock(&time_mutex);
    return t;
}

void* customer_thread(void* arg) {
    CustomerInfo* info = (CustomerInfo*)arg;
    int customer_id = info->customer_id;
    int arrival_time = info->arrival_time;
    free(info);
    
    // Get a unique index for this customer
    int idx = get_customer_index(customer_id);
    
    pthread_mutex_lock(&active_mutex);
    active_customers++;
    pthread_mutex_unlock(&active_mutex);
    
    // Wait for arrival
    wait_until_time(arrival_time);
    
    // Try to enter
    pthread_mutex_lock(&bakery_mutex);
    if (customers_in_bakery >= MAX_CAPACITY) {
        pthread_mutex_unlock(&bakery_mutex);
        return NULL;
    }
    customers_in_bakery++;
    pthread_mutex_unlock(&bakery_mutex);
    
    int enter_time = get_time();
    print_event(enter_time, "Customer", customer_id, "enters");
    
    // Wait 1 second to sit
    wait_until_time(enter_time + 1);
    
    // Try to sit on sofa
    pthread_mutex_lock(&sofa_mutex);
    int sit_time = get_time();
    int is_seated = 0;
    if (seated_count < SOFA_CAPACITY) {
        seated_count++;
        sofa_queue[sofa_rear].customer_id = customer_id;
        sofa_queue[sofa_rear].seated = 1;
        sofa_rear++;
        is_seated = 1;
        print_event(sit_time, "Customer", customer_id, "sits");
    } else {
        // Stand and wait
        standing_queue[standing_rear++] = customer_id;
    }
    pthread_mutex_unlock(&sofa_mutex);
    
    if (is_seated) {
        // Wait 1 second after sitting
        wait_until_time(sit_time + 1);
    } else {
        // Wait until seated
        while (!is_seated) {
            pthread_mutex_lock(&sofa_mutex);
            for (int i = sofa_front; i < sofa_rear; i++) {
                if (sofa_queue[i].customer_id == customer_id && sofa_queue[i].seated) {
                    is_seated = 1;
                    sit_time = get_time();
                    break;
                }
            }
            pthread_mutex_unlock(&sofa_mutex);
            if (!is_seated) {
                usleep(1000);
            }
        }
        
        // Wait 1 second after sitting
        wait_until_time(sit_time + 1);
    }
    
    // Request cake
    int request_time = get_time();
    print_event(request_time, "Customer", customer_id, "requests cake");
    
    // Wait 1 second before chef can start baking
    wait_until_time(request_time + 1);
    
    pthread_mutex_lock(&baking_mutex);
    customer_needs_baking[idx] = 1;
    customer_baking_started[idx] = 0;
    customer_baking_done[idx] = 0;
    pthread_mutex_unlock(&baking_mutex);
    
    // Wait for chef to start baking
    while (1) {
        pthread_mutex_lock(&baking_mutex);
        int started = customer_baking_started[idx];
        pthread_mutex_unlock(&baking_mutex);
        if (started) break;
        usleep(1000);
    }
    
    // Wait for baking to complete
    while (1) {
        pthread_mutex_lock(&baking_mutex);
        int done = customer_baking_done[idx];
        pthread_mutex_unlock(&baking_mutex);
        if (done) break;
        usleep(1000);
    }
    
    // Pay (after baking is done)
    int pay_time = get_time();
    print_event(pay_time, "Customer", customer_id, "pays");
    
    // Wait 1 second before chef can accept payment
    wait_until_time(pay_time + 1);
    
    pthread_mutex_lock(&cash_mutex);
    customer_paid[idx] = 1;
    customer_payment_done[idx] = 0;
    customer_payment_started[idx] = 0;
    pthread_mutex_unlock(&cash_mutex);
    
    // Wait for payment to be accepted
    int payment_start_time = 0;
    while (payment_start_time == 0) {
        payment_start_time = customer_payment_started[idx];
        if (payment_start_time == 0) {
            usleep(1000);
        }
    }
    
    // Payment takes 2 seconds from when chef accepted it
    wait_until_time(payment_start_time + 2);
    
    // Leave
    int leave_time = get_time();
    print_event(leave_time, "Customer", customer_id, "leaves");
    
    // Free sofa seat first
    pthread_mutex_lock(&sofa_mutex);
    // Remove from sofa queue
    for (int i = sofa_front; i < sofa_rear; i++) {
        if (sofa_queue[i].customer_id == customer_id) {
            sofa_front = i + 1;
            seated_count--;
            break;
        }
    }
    int has_standing = (standing_front < standing_rear && seated_count < SOFA_CAPACITY);
    pthread_mutex_unlock(&sofa_mutex);
    
    // If there's a standing customer, wait 1 second before they sit
    if (has_standing) {
        wait_until_time(leave_time + 1);
        
        pthread_mutex_lock(&sofa_mutex);
        if (standing_front < standing_rear && seated_count < SOFA_CAPACITY) {
            int next_cust = standing_queue[standing_front++];
            seated_count++;
            sofa_queue[sofa_rear].customer_id = next_cust;
            sofa_queue[sofa_rear].seated = 1;
            sofa_rear++;
            int t = get_time();
            print_event(t, "Customer", next_cust, "sits");
        }
        pthread_mutex_unlock(&sofa_mutex);
    }
    
    pthread_mutex_lock(&bakery_mutex);
    customers_in_bakery--;
    pthread_mutex_unlock(&bakery_mutex);
    
    pthread_mutex_lock(&active_mutex);
    active_customers--;
    pthread_mutex_unlock(&active_mutex);
    
    return NULL;
}

void* chef_thread(void* arg) {
    int chef_id = *((int*)arg);
    free(arg);
    
    while (simulation_running) {
        // Priority 1: Accept payments - need to acquire cash register
        int found_payment = 0;
        int payment_customer_idx = -1;
        
        // Try to lock cash register
        if (pthread_mutex_trylock(&cash_mutex) == 0) {
            // Cash register is free, find a customer who has paid
            for (int i = 0; i < MAX_CUSTOMERS; i++) {
                if (customer_paid[i] && !customer_being_paid[i] && !customer_payment_done[i]) {
                    payment_customer_idx = i;
                    customer_being_paid[i] = 1;
                    customer_paid[i] = 0; // Clear the flag
                    found_payment = 1;
                    break;
                }
            }
            
            if (found_payment) {
                // Keep cash register locked during entire payment process
                int start_time = get_time();
                int payment_customer_id = customer_id_reverse[payment_customer_idx];
                print_event_with_customer(start_time, "Chef", chef_id, "accepts payment for Customer", payment_customer_id);
                
                // Mark when payment was accepted
                customer_payment_started[payment_customer_idx] = start_time;
                
                // Payment takes 2 seconds - cash register remains locked
                wait_until_time(start_time + 2);
                
                customer_payment_done[payment_customer_idx] = 1;
                customer_being_paid[payment_customer_idx] = 0;
                pthread_mutex_unlock(&cash_mutex);
                continue;
            }
            
            // No payment found, release cash register
            pthread_mutex_unlock(&cash_mutex);
        }
        
        // Priority 2: Bake cakes
        int found_baking = 0;
        int baking_customer_idx = -1;
        
        pthread_mutex_lock(&baking_mutex);
        for (int i = 0; i < MAX_CUSTOMERS; i++) {
            if (customer_needs_baking[i] && !customer_baking_started[i] && !customer_baking_done[i] && assigned_chef[i] == 0) {
                baking_customer_idx = i;
                assigned_chef[i] = chef_id;
                customer_baking_started[i] = 1;
                found_baking = 1;
                break;
            }
        }
        pthread_mutex_unlock(&baking_mutex);
        
        if (found_baking) {
            sem_wait(&oven_sem);
            
            int start_time = get_time();
            int baking_customer_id = customer_id_reverse[baking_customer_idx];
            print_event_with_customer(start_time, "Chef", chef_id, "bakes for Customer", baking_customer_id);
            
            // Baking takes 2 seconds
            wait_until_time(start_time + 2);
            
            pthread_mutex_lock(&baking_mutex);
            customer_baking_done[baking_customer_idx] = 1;
            pthread_mutex_unlock(&baking_mutex);
            
            sem_post(&oven_sem);
            continue;
        }
        
        usleep(1000);
    }
    
    return NULL;
}

int main() {
    sem_init(&oven_sem, 0, NUM_OVENS);
    memset(customer_needs_baking, 0, sizeof(customer_needs_baking));
    memset(customer_baking_started, 0, sizeof(customer_baking_started));
    memset(customer_baking_done, 0, sizeof(customer_baking_done));
    memset(customer_paid, 0, sizeof(customer_paid));
    memset(customer_payment_started, 0, sizeof(customer_payment_started));
    memset(customer_payment_done, 0, sizeof(customer_payment_done));
    memset(customer_being_paid, 0, sizeof(customer_being_paid));
    memset(assigned_chef, 0, sizeof(assigned_chef));
    
    // Start chef threads
    pthread_t chef_threads[NUM_CHEFS];
    for (int i = 0; i < NUM_CHEFS; i++) {
        int* id = malloc(sizeof(int));
        *id = i + 1;
        pthread_create(&chef_threads[i], NULL, chef_thread, id);
    }
    
    // Read input
    char line[256];
    pthread_t customer_threads[MAX_CUSTOMERS];
    int customer_count = 0;
    
    while (fgets(line, sizeof(line), stdin)) {
        if (strstr(line, "EOF")) break;
        
        int arrival_time, customer_id;
        if (sscanf(line, "%d Customer %d", &arrival_time, &customer_id) == 2) {
            CustomerInfo* info = malloc(sizeof(CustomerInfo));
            info->customer_id = customer_id;
            info->arrival_time = arrival_time;
            pthread_create(&customer_threads[customer_count++], NULL, customer_thread, info);
        }
    }
    
    int max_arrival_time = 0;
    for (int i = 0; i < customer_count; i++) {
        // We can't easily get arrival time here, so just use a safe large value
        max_arrival_time = 1000;
    }
    
    while (1) {
        usleep(100000); // 0.1 second
        pthread_mutex_lock(&time_mutex);
        simulation_time++;
        pthread_mutex_unlock(&time_mutex);
        
        // Check if all customers are done
        pthread_mutex_lock(&active_mutex);
        int active = active_customers;
        pthread_mutex_unlock(&active_mutex);
        
        // Wait until all customers have arrived and finished
        if (active == 0 && customer_count > 0 && simulation_time > 50) {
            // Wait a bit more to ensure everything is printed
            for (int i = 0; i < 5; i++) {
                usleep(100000);
                pthread_mutex_lock(&time_mutex);
                simulation_time++;
                pthread_mutex_unlock(&time_mutex);
            }
            break;
        }
        
        // Safety timeout
        if (simulation_time > max_arrival_time + 500) {
            break;
        }
    }
    
    // Signal chef threads to stop
    simulation_running = 0;
    
    // Wait for all customer threads to finish
    for (int i = 0; i < customer_count; i++) {
        pthread_join(customer_threads[i], NULL);
    }
    
    // Cancel chef threads (they may be blocked waiting)
    for (int i = 0; i < NUM_CHEFS; i++) {
        pthread_cancel(chef_threads[i]);
    }
    
    return 0;
}
